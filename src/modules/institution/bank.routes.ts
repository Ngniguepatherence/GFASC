import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import multer from 'multer';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { authenticate, requireRole } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
  ValidationError
} from '../../common/errors/app-error.js';
import { ApplicationStatus, BankStatus, UserRole } from '@prisma/client';
import { comparePassword, hashPassword } from '../../common/utils/password.js';
import { assertValidMagicBytes, resolveUploadDiskPath } from '../../common/utils/file-security.js';
import { mailService } from '../mail/mail.service.js';
import { mapDbApplicationToCase } from '../verification/case-mapper.js';
import {
  buildBankConventionDocument,
  type ConventionAcceptanceRecord
} from './convention.template.js';

export const bankRouter = Router();

const bclUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté pour la BCL signée (PDF, JPG, PNG, WEBP).'));
    }
    cb(null, true);
  }
});

export type BankStaffProfileType = 'MANAGER' | 'PROFESSIONAL' | 'ASSISTANT';

export interface BankStaffPermissions {
  canManageTeam: boolean;
  canEditOrganization: boolean;
  canSignConvention: boolean;
  canIssueBcl: boolean;
  canAuthenticateDocuments: boolean;
  canRequestClarification: boolean;
  canManageRecovery: boolean;
}

export interface BankStaffMeta {
  profileType: BankStaffProfileType;
  profileLabel: string;
  jobTitle: string | null;
  permissions: BankStaffPermissions;
}

function normalizeBankProfileType(raw?: string | null): 'PROFESSIONAL' | 'ASSISTANT' {
  const upper = String(raw || '').trim().toUpperCase();
  if (upper === 'ASSISTANT' || upper === 'BANK_PROFILE:ASSISTANT') {
    return 'ASSISTANT';
  }
  return 'PROFESSIONAL';
}

function extractBankStaffMeta(
  user: { email: string; authorityName?: string | null; authorityBadge?: string | null },
  bank?: { representativeEmail?: string | null } | null
): BankStaffMeta {
  const tag = String(user.authorityName || '').trim().toUpperCase();
  const isPrimaryRep =
    Boolean(bank?.representativeEmail) &&
    user.email.toLowerCase() === String(bank?.representativeEmail).toLowerCase();

  let profileType: BankStaffProfileType = 'PROFESSIONAL';
  if (tag === 'BANK_PROFILE:ASSISTANT') {
    profileType = 'ASSISTANT';
  } else if (tag === 'BANK_PROFILE:MANAGER' || (isPrimaryRep && tag !== 'BANK_PROFILE:PROFESSIONAL')) {
    profileType = 'MANAGER';
  } else {
    profileType = 'PROFESSIONAL';
  }

  const profileLabel =
    profileType === 'MANAGER'
      ? 'Responsable Principal'
      : profileType === 'ASSISTANT'
        ? 'Assistant(e)'
        : 'Professionnel';

  const isPrivileged = profileType === 'MANAGER' || profileType === 'PROFESSIONAL';
  return {
    profileType,
    profileLabel,
    jobTitle: user.authorityBadge?.trim() || null,
    permissions: {
      canManageTeam: isPrivileged,
      canEditOrganization: isPrivileged,
      canSignConvention: isPrivileged,
      canIssueBcl: isPrivileged,
      canAuthenticateDocuments: true,
      canRequestClarification: true,
      canManageRecovery: true
    }
  };
}

function serializeBankAgent(
  user: {
    id: string;
    email: string;
    fullName: string;
    role: UserRole;
    authorityName?: string | null;
    authorityBadge?: string | null;
    createdAt: Date;
  },
  bank?: { representativeEmail?: string | null } | null
) {
  const meta = extractBankStaffMeta(user, bank);
  return {
    id: user.id,
    email: user.email,
    fullName: user.fullName,
    role: user.role,
    createdAt: user.createdAt,
    profileType: meta.profileType,
    profileLabel: meta.profileLabel,
    jobTitle: meta.jobTitle,
    permissions: meta.permissions
  };
}

/**
 * Vérifie que l'utilisateur connecté est un BANK_AGENT rattaché à une institution financière ACTIVE ou PENDING (mode préparatoire).
 * Les comptes REJECTED ou SUSPENDED sont strictement bloqués.
 */
async function requireBankAccount(req: Request, _res: Response, next: NextFunction) {
  try {
    const actor = req.user;
    if (!actor || actor.role !== UserRole.BANK_AGENT) {
      return next(new ForbiddenError('Accès réservé aux membres des institutions financières partenaires.'));
    }
    if (!actor.bankId) {
      return next(new ForbiddenError('Aucune institution financière partenaire n’est rattachée à ce compte.', 'BANK_NOT_LINKED'));
    }

    const [bank, dbUser] = await Promise.all([
      prisma.bankInstitution.findUnique({ where: { id: actor.bankId } }),
      prisma.user.findUnique({
        where: { id: actor.userId },
        select: { id: true, email: true, fullName: true, role: true, authorityName: true, authorityBadge: true, createdAt: true }
      })
    ]);
    if (!bank) {
      return next(new NotFoundError('Institution financière introuvable en base de données.'));
    }

    if (bank.status !== BankStatus.ACTIVE && bank.status !== BankStatus.PENDING) {
      return next(
        new ForbiddenError(
          `L’accès de votre institution financière (${bank.name}) n’est pas autorisé (statut : ${bank.status}).`,
          bank.status === BankStatus.REJECTED ? 'BANK_REJECTED' : 'BANK_SUSPENDED'
        )
      );
    }

    (req as any).bank = bank;
    (req as any).isPendingBank = bank.status === BankStatus.PENDING;
    (req as any).bankStaff = dbUser
      ? serializeBankAgent(dbUser, bank)
      : {
          id: actor.userId,
          email: actor.email,
          fullName: actor.email,
          role: actor.role,
          createdAt: new Date(),
          ...extractBankStaffMeta({ email: actor.email }, bank)
        };
    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Verrouille strictement les routes opérationnelles (dossiers candidats, pièces, BCL, analyses)
 * tant que l'institution n'a pas été approuvée (ACTIVE) par l'Administration GFASC.
 */
function requireActiveBank(req: Request, _res: Response, next: NextFunction) {
  const bank = (req as any).bank;
  if (!bank || bank.status !== BankStatus.ACTIVE) {
    return next(
      new ForbiddenError(
        'Votre institution financière est en cours d’examen KYB par GFASC Inc. Les dossiers candidats, l’authentification documentaire et l’émission des lettres BCL seront débloqués automatiquement dès validation.',
        'BANK_PENDING_APPROVAL'
      )
    );
  }
  next();
}

async function fetchFullBankCase(bankId: string, idOrRef: string) {
  return prisma.candidateApplication.findFirst({
    where: {
      bankId,
      OR: [{ id: idOrRef }, { reference: idOrRef }]
    },
    include: {
      bank: true,
      candidate: {
        include: {
          user: { select: { id: true, email: true } },
          documents: { orderBy: { uploadedAt: 'desc' } }
        }
      },
      documents: { orderBy: { uploadedAt: 'desc' } }
    }
  });
}

bankRouter.use(authenticate, requireRole(UserRole.BANK_AGENT), requireBankAccount);

// GET /api/v1/bank/me - Profil organisation complet de l'institution connectée + équipe (Professionnels & Assistants) + statistiques réelles
bankRouter.get('/me', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const [bank, rawAgents, apps, recoveryCount] = await Promise.all([
      prisma.bankInstitution.findUnique({ where: { id: bankId } }),
      prisma.user.findMany({
        where: { bankId, role: UserRole.BANK_AGENT },
        select: {
          id: true,
          email: true,
          fullName: true,
          role: true,
          authorityName: true,
          authorityBadge: true,
          createdAt: true
        },
        orderBy: { createdAt: 'asc' }
      }),
      prisma.candidateApplication.findMany({
        where: { bankId },
        select: { id: true, status: true, cadBalance: true }
      }),
      prisma.recoveryCase.count({ where: { bankId } })
    ]);

    if (!bank) throw new NotFoundError('Institution financière introuvable.');

    const agents = rawAgents.map(ag => serializeBankAgent(ag, bank));
    const currentMember = (req as any).bankStaff;
    const teamCounts = {
      total: agents.length,
      managers: agents.filter(a => a.profileType === 'MANAGER').length,
      professionals: agents.filter(a => a.profileType === 'PROFESSIONAL').length,
      assistants: agents.filter(a => a.profileType === 'ASSISTANT').length
    };

    const isPending = bank.status !== BankStatus.ACTIVE;
    const pendingCount = isPending
      ? 0
      : apps.filter(a =>
          ['SUBMITTED', 'DOCUMENTS_VALIDATED', 'MANDATE_SIGNED', 'PAYMENT_CONFIRMED', 'WAITING_BANK'].includes(a.status)
        ).length;
    const verifiedCount = isPending
      ? 0
      : apps.filter(a =>
          ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'].includes(a.status)
        ).length;
    const rejectedCount = isPending ? 0 : apps.filter(a => a.status === 'REJECTED').length;
    const totalCadVerified = isPending
      ? 0
      : apps.reduce((acc, a) => acc + (a.cadBalance ? Number(a.cadBalance) : 0), 0);

    sendSuccess(res, {
      bank,
      isPendingApproval: isPending,
      currentMember,
      agents,
      teamCounts,
      stats: {
        totalCases: isPending ? 0 : apps.length,
        pendingCases: pendingCount,
        verifiedCases: verifiedCount,
        rejectedCases: rejectedCount,
        totalCadVerified,
        recoveryCases: isPending ? 0 : recoveryCount
      }
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/bank/me - Mettre à jour les informations de l'organisation bancaire
bankRouter.patch('/me', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canEditOrganization) {
      throw new ForbiddenError(
        'Les profils Assistant(e) ne peuvent pas modifier les paramètres légaux de l’institution.'
      );
    }
    const bankId = req.user!.bankId!;
    const {
      hqAddress,
      website,
      regulatorAuthority,
      representativePhone,
      currencies,
      accountTypes
    } = req.body;

    const updated = await prisma.bankInstitution.update({
      where: { id: bankId },
      data: {
        ...(hqAddress !== undefined ? { hqAddress: String(hqAddress).trim() || null } : {}),
        ...(website !== undefined ? { website: String(website).trim() || null } : {}),
        ...(regulatorAuthority !== undefined ? { regulatorAuthority: String(regulatorAuthority).trim() || null } : {}),
        ...(representativePhone !== undefined ? { representativePhone: String(representativePhone).trim() || null } : {}),
        ...(Array.isArray(currencies) && currencies.length > 0 ? { currencies } : {}),
        ...(Array.isArray(accountTypes) && accountTypes.length > 0 ? { accountTypes } : {})
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_PROFILE_UPDATED',
        entity: 'BankInstitution',
        entityId: updated.id,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(res, updated, 'Informations de votre organisation bancaire mises à jour.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/security/change-password - Rotation du mot de passe d'un officier bancaire
bankRouter.post('/security/change-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      throw new BadRequestError('Le mot de passe actuel et le nouveau mot de passe sont obligatoires.');
    }

    const pwd = String(newPassword);
    const validStrength = pwd.length >= 8 && /[A-Z]/.test(pwd) && /[a-z]/.test(pwd) && /[0-9]/.test(pwd);
    if (!validStrength) {
      throw new BadRequestError(
        'Le nouveau mot de passe doit comporter au moins 8 caractères dont 1 majuscule, 1 minuscule et 1 chiffre.'
      );
    }

    const user = await prisma.user.findUnique({ where: { id: req.user!.userId } });
    if (!user) throw new NotFoundError('Compte officier bancaire introuvable.');

    const ok = await comparePassword(String(currentPassword), user.password);
    if (!ok) {
      throw new UnauthorizedError('Le mot de passe actuel saisi est incorrect.');
    }

    const nextHash = await hashPassword(pwd);
    await prisma.user.update({
      where: { id: user.id },
      data: { password: nextHash }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: user.email,
        action: 'BANK_PASSWORD_CHANGED',
        entity: 'User',
        entityId: user.id,
        ipAddress: req.ip || '127.0.0.1'
      }
    });

    sendSuccess(res, { updated: true }, 'Mot de passe de l’officier bancaire mis à jour.');
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/agents - Ajouter un Professionnel ou un(e) Assistant(e) rattaché à l'institution connectée
bankRouter.post('/agents', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canManageTeam) {
      throw new ForbiddenError(
        'Seuls le Responsable Principal et les Professionnels peuvent créer de nouveaux profils d’équipe.'
      );
    }

    const { fullName, email, password, profileType, jobTitle } = req.body;

    if (!fullName || !email || !password || String(password).length < 8) {
      throw new BadRequestError('Nom complet, courriel professionnel et mot de passe (min. 8 car.) requis.');
    }

    const resolvedProfile = normalizeBankProfileType(profileType);
    const cleanJobTitle = typeof jobTitle === 'string' && jobTitle.trim() ? jobTitle.trim().slice(0, 120) : null;
    const cleanEmail = String(email).toLowerCase().trim();
    const existing = await prisma.user.findUnique({ where: { email: cleanEmail } });
    if (existing) {
      throw new ConflictError('Un compte utilisateur existe déjà avec cette adresse e-mail.');
    }

    const hashedPassword = await hashPassword(String(password));
    const rawAgent = await prisma.user.create({
      data: {
        email: cleanEmail,
        password: hashedPassword,
        fullName: String(fullName).trim(),
        role: UserRole.BANK_AGENT,
        bankId: bank.id,
        authorityName: `BANK_PROFILE:${resolvedProfile}`,
        authorityBadge: cleanJobTitle
      },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        authorityName: true,
        authorityBadge: true,
        createdAt: true
      }
    });

    const agent = serializeBankAgent(rawAgent, bank);

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_AGENT_CREATED',
        entity: 'User',
        entityId: agent.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          agentEmail: cleanEmail,
          profileType: agent.profileType,
          jobTitle: agent.jobTitle
        }
      }
    });

    const mailRes = await mailService.sendBankAgentInvited({
      bankName: bank.name,
      email: cleanEmail,
      fullName: agent.fullName,
      invitedBy: req.user!.email,
      profileType: resolvedProfile,
      ...(cleanJobTitle ? { jobTitle: cleanJobTitle } : {})
    });

    sendCreated(
      res,
      { agent, emailSent: mailRes.sent },
      `Profil ${agent.profileLabel} (${agent.fullName}) ajouté à ${bank.name}.`
    );
  } catch (err) {
    next(err);
  }
});

// PATCH /api/v1/bank/agents/:agentId - Mettre à jour le profil (Professionnel <-> Assistant) ou le poste d'un membre
bankRouter.patch('/agents/:agentId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canManageTeam) {
      throw new ForbiddenError(
        'Seuls le Responsable Principal et les Professionnels peuvent modifier les profils de l’équipe.'
      );
    }

    const bankId = req.user!.bankId!;
    const { agentId } = req.params;
    const { profileType, jobTitle } = req.body || {};

    const target = await prisma.user.findFirst({
      where: { id: agentId, bankId, role: UserRole.BANK_AGENT }
    });
    if (!target) {
      throw new NotFoundError('Membre d’équipe introuvable dans votre institution.');
    }

    const targetMeta = extractBankStaffMeta(target, bank);
    const nextProfile = profileType ? normalizeBankProfileType(profileType) : null;

    if (nextProfile === 'ASSISTANT') {
      if (target.id === req.user!.userId) {
        throw new BadRequestError('Vous ne pouvez pas rétrograder votre propre session en Assistant(e).');
      }
      if (targetMeta.profileType === 'MANAGER') {
        throw new BadRequestError('Le compte Responsable Principal de l’institution ne peut pas être converti en Assistant(e).');
      }
    }

    const updatedRaw = await prisma.user.update({
      where: { id: target.id },
      data: {
        ...(nextProfile ? { authorityName: `BANK_PROFILE:${nextProfile}` } : {}),
        ...(jobTitle !== undefined
          ? { authorityBadge: typeof jobTitle === 'string' && jobTitle.trim() ? jobTitle.trim().slice(0, 120) : null }
          : {})
      },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        authorityName: true,
        authorityBadge: true,
        createdAt: true
      }
    });

    const agent = serializeBankAgent(updatedRaw, bank);

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_AGENT_UPDATED',
        entity: 'User',
        entityId: agent.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId,
          targetEmail: agent.email,
          profileType: agent.profileType,
          jobTitle: agent.jobTitle
        }
      }
    });

    sendSuccess(res, { agent }, `Profil de ${agent.fullName} mis à jour (${agent.profileLabel}).`);
  } catch (err) {
    next(err);
  }
});

// DELETE /api/v1/bank/agents/:agentId - Révoquer un membre de l'équipe de l'institution connectée
bankRouter.delete('/agents/:agentId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canManageTeam) {
      throw new ForbiddenError(
        'Seuls le Responsable Principal et les Professionnels peuvent révoquer un compte d’équipe.'
      );
    }

    const bankId = req.user!.bankId!;
    const { agentId } = req.params;

    if (agentId === req.user!.userId) {
      throw new BadRequestError('Vous ne pouvez pas supprimer votre propre compte en cours d’utilisation.');
    }

    const target = await prisma.user.findFirst({
      where: { id: agentId, bankId, role: UserRole.BANK_AGENT }
    });
    if (!target) {
      throw new NotFoundError('Membre d’équipe introuvable dans votre institution.');
    }

    const allAgents = await prisma.user.findMany({
      where: { bankId, role: UserRole.BANK_AGENT },
      select: { id: true, email: true, authorityName: true, authorityBadge: true }
    });
    if (allAgents.length <= 1) {
      throw new BadRequestError('Impossible de supprimer le dernier compte actif de l’institution financière.');
    }

    const targetMeta = extractBankStaffMeta(target, bank);
    const remainingManagersOrPros = allAgents.filter(a => {
      if (a.id === target.id) return false;
      const m = extractBankStaffMeta(a, bank);
      return m.profileType === 'MANAGER' || m.profileType === 'PROFESSIONAL';
    }).length;

    if (
      (targetMeta.profileType === 'MANAGER' || targetMeta.profileType === 'PROFESSIONAL') &&
      remainingManagersOrPros === 0
    ) {
      throw new BadRequestError(
        'Au moins un Responsable Principal ou Professionnel doit rester actif au sein de l’institution.'
      );
    }

    await prisma.user.delete({ where: { id: target.id } });

    await prisma.auditLog.create({
      data: {
        actorEmail: req.user!.email,
        action: 'BANK_AGENT_REMOVED',
        entity: 'User',
        entityId: target.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { bankId, removedEmail: target.email, profileType: targetMeta.profileType }
      }
    });

    sendSuccess(res, { removed: true, id: target.id }, `Accès révoqué pour ${target.fullName}.`);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/analytics - Analytiques et métriques 100% PostgreSQL cloisonnées par bankId
bankRouter.get('/analytics', requireActiveBank, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      select: { id: true, status: true, cadBalance: true, currency: true, submittedAt: true }
    });

    const totalCases = apps.length;
    const pendingStatuses = [
      'SUBMITTED',
      'DOCUMENTS_VALIDATED',
      'MANDATE_PENDING',
      'MANDATE_SIGNED',
      'PAYMENT_PENDING',
      'PAYMENT_CONFIRMED',
      'WAITING_BANK'
    ];
    const verifiedStatuses = ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'];

    const pendingCases = apps.filter(a => pendingStatuses.includes(a.status)).length;
    const verifiedCases = apps.filter(a => verifiedStatuses.includes(a.status)).length;
    const completedCases = apps.filter(a => a.status === 'COMPLETED').length;
    const suspendedCases = apps.filter(a => a.status === 'SUSPENDED').length;
    const rejectedCases = apps.filter(a => a.status === 'REJECTED').length;
    const totalCadVerified = apps.reduce((acc, a) => acc + (a.cadBalance ? Number(a.cadBalance) : 0), 0);

    const certificationRate = totalCases > 0 ? Math.round((verifiedCases / totalCases) * 100) : 0;
    const rejectionRate = totalCases > 0 ? Math.round((rejectedCases / totalCases) * 100) : 0;

    const now = new Date();
    const monthlyVolume: { month: string; received: number; verified: number; rejected: number }[] = [];
    for (let i = 5; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
      const y = d.getFullYear();
      const m = d.getMonth();
      const label = `${String(m + 1).padStart(2, '0')}/${String(y).slice(-2)}`;
      const inMonth = apps.filter(a => {
        const ad = new Date(a.submittedAt);
        return ad.getFullYear() === y && ad.getMonth() === m;
      });
      monthlyVolume.push({
        month: label,
        received: inMonth.length,
        verified: inMonth.filter(a => verifiedStatuses.includes(a.status)).length,
        rejected: inMonth.filter(a => a.status === 'REJECTED').length
      });
    }

    const statusCounts: Record<string, number> = {};
    const currencyMap: Record<string, { currency: string; count: number; totalCad: number }> = {};

    for (const a of apps) {
      statusCounts[a.status] = (statusCounts[a.status] || 0) + 1;
      const cur = a.currency || 'XAF';
      if (!currencyMap[cur]) {
        currencyMap[cur] = { currency: cur, count: 0, totalCad: 0 };
      }
      currencyMap[cur]!.count += 1;
      currencyMap[cur]!.totalCad += a.cadBalance ? Number(a.cadBalance) : 0;
    }

    sendSuccess(res, {
      totalCases,
      pendingCases,
      verifiedCases,
      completedCases,
      suspendedCases,
      rejectedCases,
      totalCadVerified,
      certificationRate,
      rejectionRate,
      monthlyVolume,
      statusDistribution: Object.entries(statusCounts).map(([status, count]) => ({ status, count })),
      currencyBreakdown: Object.values(currencyMap)
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/audit - Journaux d'audit PostgreSQL filtrés sur l'organisation bancaire
bankRouter.get('/audit', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const [agents, apps] = await Promise.all([
      prisma.user.findMany({ where: { bankId: bank.id }, select: { email: true } }),
      prisma.candidateApplication.findMany({ where: { bankId: bank.id }, select: { reference: true } })
    ]);

    const actorEmails = Array.from(new Set(agents.map(a => a.email)));
    const entityIds = Array.from(
      new Set([bank.id, bank.code, bank.kybReference, ...apps.map(a => a.reference)].filter(Boolean) as string[])
    );

    const logs = await prisma.auditLog.findMany({
      where: {
        OR: [
          ...(actorEmails.length > 0 ? [{ actorEmail: { in: actorEmails } }] : []),
          ...(entityIds.length > 0 ? [{ entityId: { in: entityIds } }] : [])
        ]
      },
      orderBy: { timestamp: 'desc' },
      take: 80
    });

    sendSuccess(res, logs);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/convention - Contrat / Convention de Collaboration officielle GFASC <-> Banque
bankRouter.get('/convention', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const latestSign = await prisma.auditLog.findFirst({
      where: {
        action: 'BANK_CONVENTION_ACCEPTED',
        entity: 'BankConvention',
        entityId: bank.id
      },
      orderBy: { timestamp: 'desc' }
    });

    const meta = (latestSign?.metadata && typeof latestSign.metadata === 'object'
      ? latestSign.metadata
      : {}) as Record<string, any>;

    const acceptance: ConventionAcceptanceRecord = latestSign
      ? {
          signed: true,
          signedAt: meta.signedAt || latestSign.timestamp.toISOString(),
          signatoryName: meta.signatoryName || bank.representativeName || latestSign.actorEmail,
          signatoryTitle: meta.signatoryTitle || bank.representativeTitle || 'Représentant Habilité',
          city: meta.city || '',
          signedByEmail: latestSign.actorEmail,
          sealHash: meta.sealHash || undefined,
          ...(meta.signatureMode === 'DRAWN' || meta.signatureMode === 'TYPED'
            ? { signatureMode: meta.signatureMode }
            : {}),
          ...(typeof meta.signatureImage === 'string' && meta.signatureImage.startsWith('data:image/png;base64,')
            ? { signatureImage: meta.signatureImage }
            : {})
        }
      : { signed: false };

    const doc = buildBankConventionDocument(bank, acceptance);
    sendSuccess(res, doc);
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/convention/accept - Signature électronique et scellement SHA-256 de la Convention GFASC
bankRouter.post('/convention/accept', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canSignConvention) {
      throw new ForbiddenError(
        'La signature officielle de la Convention GFASC est réservée au Responsable Principal ou à un Professionnel habilité.'
      );
    }
    const bank = (req as any).bank;
    const actor = req.user!;
    const { signatoryName, signatoryTitle, city, signatureMode, signatureImage } = req.body || {};

    const cleanName = String(signatoryName || bank.representativeName || actor.email).trim();
    const cleanTitle = String(signatoryTitle || bank.representativeTitle || 'Directeur Conformité').trim();
    const cleanCity = String(city || '').trim();
    const cleanSigMode: 'TYPED' | 'DRAWN' = signatureMode === 'DRAWN' ? 'DRAWN' : 'TYPED';
    const cleanSigImage =
      typeof signatureImage === 'string' &&
      /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(signatureImage) &&
      signatureImage.length <= 220_000
        ? signatureImage
        : undefined;

    if (cleanName.length < 2) {
      throw new BadRequestError('Le nom complet du signataire habilité est obligatoire.');
    }

    const baseDoc = buildBankConventionDocument(bank, null);
    const signedAt = new Date().toISOString();
    const sealHash =
      'SHA256-' +
      crypto
        .createHash('sha256')
        .update(
          `${baseDoc.conventionRef}|${baseDoc.contractHash}|${bank.id}|${cleanName}|${cleanTitle}|${actor.email}|${signedAt}|${cleanSigMode}`
        )
        .digest('hex')
        .slice(0, 20)
        .toUpperCase();

    const acceptance: ConventionAcceptanceRecord = {
      signed: true,
      signedAt,
      signatoryName: cleanName,
      signatoryTitle: cleanTitle,
      city: cleanCity,
      signedByEmail: actor.email,
      sealHash,
      signatureMode: cleanSigMode,
      ...(cleanSigImage ? { signatureImage: cleanSigImage } : {})
    };

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CONVENTION_ACCEPTED',
        entity: 'BankConvention',
        entityId: bank.id,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          conventionRef: baseDoc.conventionRef,
          contractHash: baseDoc.contractHash,
          bankName: bank.name,
          signatoryName: cleanName,
          signatoryTitle: cleanTitle,
          city: cleanCity,
          signedAt,
          sealHash,
          signatureMode: cleanSigMode,
          ...(cleanSigImage ? { signatureImage: cleanSigImage } : {})
        }
      }
    });

    await mailService.createNotification({
      role: UserRole.GFASC_ADMIN,
      title: `Convention GFASC signée — ${bank.name}`,
      body: `${cleanName} (${cleanTitle}) a contresigné électroniquement la Convention ${baseDoc.conventionRef} (Scellé ${sealHash}).`,
      category: 'BANK_CONVENTION',
      link: '/admin/partners'
    });

    const signedDoc = buildBankConventionDocument(bank, acceptance);
    sendCreated(res, signedDoc, `Convention ${baseDoc.conventionRef} signée et scellée électroniquement.`);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/documents - Poste central d'authentification des documents candidats issus de la banque
bankRouter.get('/documents', requireActiveBank, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const { status, search } = req.query as Record<string, string>;

    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    const items: Array<{
      id: string;
      caseId: string;
      caseReference: string;
      caseStatus: string;
      candidateName: string;
      candidateEmail: string;
      candidatePassport: string;
      accountNumber: string;
      currency: string;
      name: string;
      category: string;
      mimeType: string;
      size: number;
      fileUrl: string | null;
      checksumSha256: string | null;
      uploadedAt: string;
      bankReview: {
        status: 'PENDING' | 'VERIFIED' | 'FLAGGED';
        note?: string;
        reviewedBy?: string;
        reviewedAt?: string;
      };
    }> = [];

    for (const app of apps) {
      const seen = new Set<string>();
      const rawDocs = [...(app.documents || []), ...(app.candidate?.documents || [])];
      for (const d of rawDocs) {
        if (seen.has(d.id)) continue;
        seen.add(d.id);

        const ocr =
          d.ocrData && typeof d.ocrData === 'object' && !Array.isArray(d.ocrData)
            ? (d.ocrData as Record<string, any>)
            : {};
        const review = ocr.bankReview && typeof ocr.bankReview === 'object' ? ocr.bankReview : null;
        const reviewStatus: 'PENDING' | 'VERIFIED' | 'FLAGGED' =
          review?.status === 'FLAGGED'
            ? 'FLAGGED'
            : review?.status === 'VERIFIED'
              ? 'VERIFIED'
              : 'PENDING';

        items.push({
          id: d.id,
          caseId: app.id,
          caseReference: app.reference,
          caseStatus: app.status,
          candidateName: `${app.applicantFirstName} ${app.applicantLastName}`.trim(),
          candidateEmail: app.candidate?.user?.email || '',
          candidatePassport: app.applicantPassportNumber || '',
          accountNumber: app.accountNumber || '',
          currency: app.currency || 'XAF',
          name: d.fileName,
          category: d.type,
          mimeType: d.mimeType,
          size: d.fileSize,
          fileUrl: d.fileUrl || null,
          checksumSha256: d.checksumSha256 || null,
          uploadedAt: d.uploadedAt.toISOString(),
          bankReview: {
            status: reviewStatus,
            note: review?.note,
            reviewedBy: review?.reviewedBy,
            reviewedAt: review?.reviewedAt
          }
        });
      }
    }

    const summary = {
      total: items.length,
      pending: items.filter(i => i.bankReview.status === 'PENDING').length,
      verified: items.filter(i => i.bankReview.status === 'VERIFIED').length,
      flagged: items.filter(i => i.bankReview.status === 'FLAGGED').length
    };

    let filtered = items;
    if (status && ['PENDING', 'VERIFIED', 'FLAGGED'].includes(status.toUpperCase())) {
      const target = status.toUpperCase();
      filtered = filtered.filter(i => i.bankReview.status === target);
    }
    if (search && search.trim()) {
      const q = search.trim().toLowerCase();
      filtered = filtered.filter(i =>
        `${i.name} ${i.category} ${i.candidateName} ${i.caseReference} ${i.accountNumber} ${i.candidatePassport}`
          .toLowerCase()
          .includes(q)
      );
    }

    sendSuccess(res, { summary, documents: filtered });
  } catch (err) {
    next(err);
  }
});

// Toutes les routes opérationnelles /cases/* exigent une institution ACTIVE (approuvée par GFASC)
bankRouter.use('/cases', requireActiveBank);

// GET /api/v1/bank/cases - Liste des dossiers candidats assignés exclusivement à la banque connectée
bankRouter.get('/cases', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const { filter, search } = req.query as Record<string, string>;

    const apps = await prisma.candidateApplication.findMany({
      where: { bankId },
      orderBy: { submittedAt: 'desc' },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    let mapped = apps.map(mapDbApplicationToCase);

    if (filter === 'pending') {
      mapped = mapped.filter(
        c => !['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED', 'REJECTED'].includes(c.status)
      );
    } else if (filter === 'completed') {
      mapped = mapped.filter(c => ['BANK_VERIFIED', 'GFASC_REVIEW', 'COMPLETED'].includes(c.status));
    } else if (filter === 'rejected') {
      mapped = mapped.filter(c => c.status === 'REJECTED');
    }

    if (search) {
      const q = search.toLowerCase();
      mapped = mapped.filter(c =>
        `${c.reference} ${c.candidate.firstName} ${c.candidate.lastName} ${c.candidate.passportNumber}`
          .toLowerCase()
          .includes(q)
      );
    }

    sendSuccess(res, mapped);
  } catch (err) {
    next(err);
  }
});

// GET /api/v1/bank/cases/:id - Détail d'un dossier candidat de la banque connectée
bankRouter.get('/cases/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bankId = req.user!.bankId!;
    const app = await fetchFullBankCase(bankId, req.params.id);

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non assigné à votre établissement bancaire.');
    }

    sendSuccess(res, mapDbApplicationToCase(app));
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/documents/:docId/verify - Contrôle de conformité pièce par pièce par la banque
bankRouter.post(
  '/cases/:id/documents/:docId/verify',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const actor = req.user!;
      const { id, docId } = req.params;
      const { status, note } = req.body;

      if (status !== 'VERIFIED' && status !== 'FLAGGED') {
        throw new BadRequestError('Statut de contrôle invalide. Valeurs attendues : VERIFIED ou FLAGGED.');
      }

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const doc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
      if (!doc || (doc.applicationId !== app.id && doc.candidateId !== app.candidateId)) {
        throw new NotFoundError('Document introuvable pour ce dossier candidat.');
      }

      const existingOcr =
        doc.ocrData && typeof doc.ocrData === 'object' && !Array.isArray(doc.ocrData)
          ? (doc.ocrData as Record<string, any>)
          : {};

      const bankReview = {
        status,
        note: note ? String(note).trim() : undefined,
        reviewedBy: actor.email,
        reviewedAt: new Date().toISOString()
      };

      await prisma.candidateDocument.update({
        where: { id: doc.id },
        data: {
          isVerified: status === 'VERIFIED',
          ocrData: {
            ...existingOcr,
            bankReview
          }
        }
      });

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_DOCUMENT_REVIEWED',
          entity: 'CandidateDocument',
          entityId: doc.id,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            caseReference: app.reference,
            fileName: doc.fileName,
            status,
            note: bankReview.note
          }
        }
      });

      const refreshed = await fetchFullBankCase(bankId, app.id);
      sendSuccess(
        res,
        mapDbApplicationToCase(refreshed!),
        status === 'VERIFIED'
          ? `Document "${doc.fileName}" marqué authentifié par la banque.`
          : `Anomalie signalée sur "${doc.fileName}".`
      );
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/bank/cases/:id/documents/:docId/file - Streaming sécurisé authentifié d'une pièce justificative
bankRouter.get(
  '/cases/:id/documents/:docId/file',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const actor = req.user!;
      const { id, docId } = req.params;
      const forceDownload = req.query.download === '1' || req.query.download === 'true';

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const doc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
      if (!doc || (doc.applicationId !== app.id && doc.candidateId !== app.candidateId)) {
        throw new NotFoundError('Document introuvable pour ce dossier candidat.');
      }

      const fullDiskPath = resolveUploadDiskPath(doc.storageKey || doc.fileUrl);
      if (!fs.existsSync(fullDiskPath)) {
        throw new NotFoundError('Le fichier physique est introuvable sur le serveur.');
      }

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_DOCUMENT_VIEWED',
          entity: 'CandidateDocument',
          entityId: doc.id,
          ipAddress: req.ip || '127.0.0.1',
          metadata: { caseReference: app.reference, fileName: doc.fileName, download: forceDownload }
        }
      });

      const safeDisplayName = doc.fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
      res.setHeader(
        'Content-Disposition',
        `${forceDownload ? 'attachment' : 'inline'}; filename="${safeDisplayName}"`
      );
      res.sendFile(fullDiskPath);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/bank/cases/:id/clarify - Demander des compléments au candidat (statut SUSPENDED)
bankRouter.post('/cases/:id/clarify', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const { reason, message, requiredDocuments } = req.body;

    const cleanReason = String(reason || '').trim();
    const cleanMessage = String(message || '').trim();
    if (!cleanReason || !cleanMessage) {
      throw new BadRequestError('Un motif et des instructions détaillées sont obligatoires pour demander un complément.');
    }

    const app = await fetchFullBankCase(bank.id, id);
    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Ce dossier est déjà certifié RVD par GFASC Inc. et ne peut plus être suspendu par la banque.');
    }

    const docsList: string[] = Array.isArray(requiredDocuments)
      ? requiredDocuments.map(x => String(x).trim()).filter(Boolean)
      : [];

    const combinedComment =
      docsList.length > 0
        ? `${cleanMessage}\nPièces demandées : ${docsList.join(', ')}`
        : cleanMessage;

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.SUSPENDED,
        rejectionReason: cleanReason,
        rejectionComment: combinedComment
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CLARIFICATION_REQUESTED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          reason: cleanReason,
          requiredDocuments: docsList
        }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Complément demandé par ${bank.name} (${updated.reference})`,
        body: `${cleanReason} — ${combinedComment}`,
        category: 'BANK_CLARIFICATION',
        link: '/candidate/documents'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `Dossier suspendu pour complément — ${updated.reference}`,
        body: `${bank.name} requiert des compléments pour ${candidateName} : ${cleanReason}`,
        category: 'ADMIN_REVIEW',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankClarificationRequested({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        reason: cleanReason,
        message: cleanMessage,
        requiredDocuments: docsList
      });
    }

    sendSuccess(
      res,
      mapDbApplicationToCase(updated),
      `Demande de complément envoyée au candidat (${updated.reference} suspendu).`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/bcl-document - Téléverser le scan officiel signé/tamponné de la BCL
bankRouter.post(
  '/cases/:id/bcl-document',
  bclUpload.single('bclFile'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bank = (req as any).bank;
      const actor = req.user!;
      const { id } = req.params;

      if (!req.file?.buffer) {
        throw new BadRequestError('Veuillez sélectionner un fichier PDF ou image pour le scan BCL tamponné.');
      }

      assertValidMagicBytes(req.file.buffer, req.file.mimetype);

      const app = await fetchFullBankCase(bank.id, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const safeName = req.file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
      const storageKey = `bcl/${app.reference}/${Date.now()}_${safeName}`;
      const fullDiskPath = path.resolve(config.uploadDir, storageKey);
      await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
      await fs.promises.writeFile(fullDiskPath, req.file.buffer);

      const checksum = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
      const fileUrl = `/uploads/${storageKey}`;
      const existingBcl =
        app.bclData && typeof app.bclData === 'object' && !Array.isArray(app.bclData)
          ? (app.bclData as Record<string, any>)
          : {};

      const updated = await prisma.candidateApplication.update({
        where: { id: app.id },
        data: {
          bclData: {
            ...existingBcl,
            stampedFileName: req.file.originalname,
            stampedFileUrl: fileUrl,
            stampedStorageKey: storageKey,
            stampedMimeType: req.file.mimetype,
            stampedFileSize: req.file.size,
            stampedChecksum: checksum,
            stampedUploadedAt: new Date().toISOString(),
            stampedUploadedBy: actor.email
          }
        },
        include: {
          bank: true,
          candidate: {
            include: {
              user: { select: { id: true, email: true } },
              documents: { orderBy: { uploadedAt: 'desc' } }
            }
          },
          documents: { orderBy: { uploadedAt: 'desc' } }
        }
      });

      await prisma.auditLog.create({
        data: {
          actorEmail: actor.email,
          action: 'BANK_BCL_DOCUMENT_UPLOADED',
          entity: 'CandidateApplication',
          entityId: updated.reference,
          ipAddress: req.ip || '127.0.0.1',
          metadata: {
            bankId: bank.id,
            fileName: req.file.originalname,
            checksum
          }
        }
      });

      sendSuccess(
        res,
        mapDbApplicationToCase(updated),
        `Scan officiel de la lettre BCL (${req.file.originalname}) archivé avec succès.`
      );
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/v1/bank/cases/:id/bcl-document/file - Streaming sécurisé du scan BCL tamponné
bankRouter.get(
  '/cases/:id/bcl-document/file',
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bankId = req.user!.bankId!;
      const { id } = req.params;
      const forceDownload = req.query.download === '1' || req.query.download === 'true';

      const app = await fetchFullBankCase(bankId, id);
      if (!app) {
        throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
      }

      const bcl = (app.bclData as Record<string, any> | null) || null;
      if (!bcl?.stampedStorageKey && !bcl?.stampedFileUrl) {
        throw new NotFoundError('Aucun scan BCL tamponné n’a été téléversé pour ce dossier.');
      }

      const fullDiskPath = resolveUploadDiskPath(bcl.stampedStorageKey || bcl.stampedFileUrl);
      if (!fs.existsSync(fullDiskPath)) {
        throw new NotFoundError('Le fichier BCL tamponné est introuvable sur le serveur.');
      }

      const fileName = String(bcl.stampedFileName || `BCL_${app.reference}.pdf`);
      const safeDisplayName = fileName.replace(/[^a-zA-Z0-9._ -]/g, '_');
      res.removeHeader('X-Frame-Options');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
      res.setHeader('Content-Type', bcl.stampedMimeType || 'application/pdf');
      res.setHeader(
        'Content-Disposition',
        `${forceDownload ? 'attachment' : 'inline'}; filename="${safeDisplayName}"`
      );
      res.sendFile(fullDiskPath);
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/v1/bank/cases/:id/validate - Validation financière et émission Lettre BCL par la banque
bankRouter.post('/cases/:id/validate', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canIssueBcl) {
      throw new ForbiddenError(
        'Les profils Assistant(e) peuvent pré-contrôler et authentifier les documents, mais la validation finale et la signature BCL sont réservées aux Professionnels et au Responsable Principal.'
      );
    }
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const {
      localBalance,
      cadBalance,
      rate,
      currency,
      signatoryName,
      signatoryTitle,
      city,
      signatureData,
      complianceChecks,
      internalNotes
    } = req.body;

    const app = await prisma.candidateApplication.findFirst({
      where: {
        bankId: bank.id,
        OR: [{ id }, { reference: id }]
      },
      include: {
        candidate: { include: { user: true } }
      }
    });

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Ce dossier est déjà certifié RVD par GFASC Inc. et ne peut plus être modifié.');
    }

    if (!app.mandateSigned) {
      throw new BadRequestError(
        'Le mandat électronique de divulgation bancaire (Étape 3) doit être signé avant d’émettre une lettre BCL.'
      );
    }

    const numLocal = Number(localBalance);
    const numRate = Number(rate) || 1;
    const numCad =
      cadBalance !== undefined ? Number(cadBalance) : Math.round((numLocal / numRate) * 100) / 100;

    if (!numLocal || numLocal <= 0) {
      throw new BadRequestError('Le solde vérifié en devise locale doit être supérieur à zéro.');
    }

    const signatureDate = new Date().toISOString();
    const cleanSignatory = String(signatoryName || actor.email).trim();
    const bclRef = `BCL-${app.reference}-${crypto.randomInt(1000, 9999)}`;
    const bclHash =
      'SHA256-' +
      crypto
        .createHash('sha256')
        .update(
          `${bclRef}|${app.reference}|${bank.swiftCode || bank.code}|${numLocal}|${numCad}|${cleanSignatory}|${signatureDate}`
        )
        .digest('hex')
        .slice(0, 16)
        .toUpperCase();

    const existingBcl =
      app.bclData && typeof app.bclData === 'object' && !Array.isArray(app.bclData)
        ? (app.bclData as Record<string, any>)
        : {};

    const bclData = {
      ...existingBcl,
      bankName: bank.name,
      bankSwift: bank.swiftCode,
      bankCountry: bank.country,
      bankLicenseNumber: bank.licenseNumber,
      verifiedBalanceLocal: numLocal,
      verifiedBalanceXaf: numLocal,
      verifiedBalanceCad: numCad,
      currency: currency || app.currency || 'XAF',
      rate: numRate,
      signatoryName: cleanSignatory,
      signatoryTitle: signatoryTitle || 'Officier de Conformité Bancaire',
      signatoryEmail: actor.email,
      city: city || '',
      signatureDate,
      signatureData: signatureData || `${cleanSignatory} · ${bank.code} · CERTIFIED`,
      bclRef,
      bclHash,
      complianceChecks: complianceChecks || { mandate: true, noLien: true, originals: true },
      internalNotes: internalNotes ? String(internalNotes).trim() : undefined
    };

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.BANK_VERIFIED,
        localBalance: numLocal,
        cadBalance: numCad,
        exchangeRate: numRate,
        currency: currency || app.currency || 'XAF',
        rejectionReason: null,
        rejectionComment: null,
        bclData
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.candidateProfile.update({
      where: { id: app.candidateId },
      data: { currentStep: Math.max(app.candidate.currentStep, 5) }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_BCL_ISSUED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: {
          bankId: bank.id,
          bankName: bank.name,
          bclRef,
          bclHash,
          localBalance: numLocal,
          cadBalance: numCad,
          currency: updated.currency
        }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Lettre BCL émise par ${bank.name}`,
        body: `Votre solde (${numCad.toLocaleString('fr-CA', { minimumFractionDigits: 2 })} $ CAD) a été certifié par ${bank.name} (${bclRef}).`,
        category: 'BANK_VALIDATION',
        link: '/candidate/verification/status'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `BCL reçue — ${updated.reference}`,
        body: `${bank.name} a certifié le dossier de ${candidateName} (${bclRef}). Revue finale GFASC requise.`,
        category: 'ADMIN_REVIEW',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankValidationDecision({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        status: 'BANK_VERIFIED',
        cadBalance: numCad,
        bclRef
      });
    }

    sendSuccess(
      res,
      mapDbApplicationToCase(updated),
      `Lettre BCL (${bclRef}) signée et transmise à GFASC Inc.`
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/bank/cases/:id/reject - Rejet / Signalement motivé d'un dossier par la banque
bankRouter.post('/cases/:id/reject', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const currentStaff = (req as any).bankStaff;
    if (!currentStaff?.permissions?.canIssueBcl) {
      throw new ForbiddenError(
        'Les profils Assistant(e) peuvent signaler des pièces et demander des clarifications, mais le rejet définitif d’un dossier est réservé aux Professionnels et au Responsable Principal.'
      );
    }
    const bank = (req as any).bank;
    const actor = req.user!;
    const { id } = req.params;
    const { reason, rejectionReason, comment, rejectionComment } = req.body;

    const finalReason = (rejectionReason || reason || '').trim();
    if (!finalReason) {
      throw new BadRequestError('Un motif de rejet est obligatoire.');
    }

    const app = await prisma.candidateApplication.findFirst({
      where: {
        bankId: bank.id,
        OR: [{ id }, { reference: id }]
      },
      include: {
        candidate: { include: { user: true } }
      }
    });

    if (!app) {
      throw new NotFoundError('Dossier introuvable ou non rattaché à votre établissement bancaire.');
    }

    if (app.status === ApplicationStatus.COMPLETED) {
      throw new BadRequestError('Un dossier déjà certifié RVD ne peut plus être rejeté par la banque.');
    }

    const updated = await prisma.candidateApplication.update({
      where: { id: app.id },
      data: {
        status: ApplicationStatus.REJECTED,
        rejectionReason: finalReason,
        rejectionComment: (rejectionComment || comment || '').trim() || null
      },
      include: {
        bank: true,
        candidate: {
          include: {
            user: { select: { id: true, email: true } },
            documents: { orderBy: { uploadedAt: 'desc' } }
          }
        },
        documents: { orderBy: { uploadedAt: 'desc' } }
      }
    });

    await prisma.auditLog.create({
      data: {
        actorEmail: actor.email,
        action: 'BANK_CASE_REJECTED',
        entity: 'CandidateApplication',
        entityId: updated.reference,
        ipAddress: req.ip || '127.0.0.1',
        metadata: { bankId: bank.id, bankName: bank.name, reason: finalReason }
      }
    });

    const candidateEmail = updated.candidate?.user?.email;
    const candidateName = `${updated.applicantFirstName} ${updated.applicantLastName}`;

    await Promise.all([
      mailService.createNotification({
        userId: updated.candidate?.user?.id,
        title: `Dossier rejeté par ${bank.name}`,
        body: `Motif : ${finalReason}. ${updated.rejectionComment || ''}`,
        category: 'BANK_REJECTION',
        link: '/candidate/verification/status'
      }),
      mailService.createNotification({
        role: UserRole.GFASC_ADMIN,
        title: `Rejet bancaire — ${updated.reference}`,
        body: `${bank.name} a signalé/rejeté le dossier de ${candidateName} (${finalReason}).`,
        category: 'FRAUD_ALERT',
        link: `/admin/verifications/${updated.id}`
      })
    ]);

    if (candidateEmail) {
      await mailService.sendBankValidationDecision({
        candidateEmail,
        candidateName,
        caseReference: updated.reference,
        bankName: bank.name,
        status: 'REJECTED',
        reason: finalReason,
        comment: updated.rejectionComment || undefined
      });
    }

    sendSuccess(res, mapDbApplicationToCase(updated), `Dossier ${updated.reference} rejeté.`);
  } catch (err) {
    next(err);
  }
});
