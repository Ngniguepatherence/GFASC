import { Router, Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { recoveryController } from './recovery.controller.js';
import { authenticate, requireAdminVault, requireRole } from '../../common/middlewares/auth.middleware.js';
import { validateBody } from '../../common/middlewares/validate.middleware.js';
import { ForbiddenError, ValidationError } from '../../common/errors/app-error.js';
import { BankStatus, UserRole } from '@prisma/client';
import { prisma } from '../../lib/prisma.js';
import {
  transmitCaseSchema,
  payInvestigationFeeSchema,
  issueAcknowledgmentSchema,
  submitInvestigationReportSchema,
  addRecoveryActionSchema
} from './recovery.schemas.js';

const recoveryAttachmentUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (!allowed.includes(file.mimetype)) {
      return cb(new ValidationError('Format non supporté. Formats acceptés : PDF, JPG, PNG, WEBP.'));
    }
    cb(null, true);
  }
});

// Bloque l'accès au module Recouvrement pour les institutions financières encore en attente d'approbation KYB
async function requireActiveBankIfBankAgent(req: Request, _res: Response, next: NextFunction) {
  try {
    if (req.user?.role !== UserRole.BANK_AGENT) return next();
    if (!req.user.bankId) {
      return next(new ForbiddenError('Aucune institution financière active rattachée.', 'BANK_NOT_LINKED'));
    }
    const bank = await prisma.bankInstitution.findUnique({
      where: { id: req.user.bankId },
      select: { status: true }
    });
    if (!bank || bank.status !== BankStatus.ACTIVE) {
      return next(
        new ForbiddenError(
          'Le module Recouvrement & Dépistage sera débloqué automatiquement dès l’approbation KYB de votre institution par GFASC Inc.',
          'BANK_PENDING_APPROVAL'
        )
      );
    }
    next();
  } catch (err) {
    next(err);
  }
}

// 1. Routes dédiées Portail Banque (/api/v1/bank/recovery)
export const bankRecoveryRouter = Router();

bankRecoveryRouter.get('/mandate-template', recoveryController.getMandateTemplate);
bankRecoveryRouter.use(authenticate, requireActiveBankIfBankAgent);
bankRecoveryRouter.post(
  '/attachments/upload',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  recoveryAttachmentUpload.single('file'),
  recoveryController.uploadAttachment
);
bankRecoveryRouter.post(
  '/cases',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  validateBody(transmitCaseSchema),
  recoveryController.transmitCase
);
bankRecoveryRouter.post(
  '/cases/:caseId/investigation-fee/pay',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  validateBody(payInvestigationFeeSchema),
  recoveryController.payInvestigationFee
);
bankRecoveryRouter.get(
  '/cases',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  recoveryController.listCases
);
bankRecoveryRouter.get(
  '/cases/:caseId',
  requireRole(UserRole.BANK_AGENT, UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  recoveryController.getCaseById
);

// 2. Routes dédiées Portail GFASC Recouvrement (/api/v1/gfasc/recovery)
export const gfascRecoveryRouter = Router();
gfascRecoveryRouter.use(
  authenticate,
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR)
);

gfascRecoveryRouter.get('/cases', recoveryController.listCases);
gfascRecoveryRouter.get('/cases/:caseId', recoveryController.getCaseById);
gfascRecoveryRouter.post(
  '/cases/:caseId/acknowledgment',
  requireAdminVault,
  validateBody(issueAcknowledgmentSchema),
  recoveryController.issueAcknowledgment
);
gfascRecoveryRouter.post(
  '/cases/:caseId/actions',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  validateBody(addRecoveryActionSchema),
  recoveryController.addRecoveryAction
);
gfascRecoveryRouter.get('/cases/:caseId/summary-report', recoveryController.getSummaryReport);

// 3. Routes dédiées Portail GFASC Dépistage / Enquêtes (/api/v1/gfasc/investigations)
export const gfascInvestigationRouter = Router();
gfascInvestigationRouter.use(
  authenticate,
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR)
);

gfascInvestigationRouter.post(
  '/:caseId/report',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  validateBody(submitInvestigationReportSchema),
  recoveryController.submitInvestigationReport
);

// 4. Router unifié (/api/v1/recovery)
export const unifiedRecoveryRouter = Router();

unifiedRecoveryRouter.get('/mandate-template', recoveryController.getMandateTemplate);
unifiedRecoveryRouter.use(authenticate, requireActiveBankIfBankAgent);
unifiedRecoveryRouter.get('/cases', recoveryController.listCases);
unifiedRecoveryRouter.get('/cases/:id', recoveryController.getCaseById);
unifiedRecoveryRouter.post('/cases', validateBody(transmitCaseSchema), recoveryController.transmitCase);
unifiedRecoveryRouter.post('/cases/:caseId/fee', validateBody(payInvestigationFeeSchema), recoveryController.payInvestigationFee);
unifiedRecoveryRouter.post(
  '/cases/:caseId/investigation-fee/pay',
  validateBody(payInvestigationFeeSchema),
  recoveryController.payInvestigationFee
);
unifiedRecoveryRouter.post(
  '/cases/:caseId/ar',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  validateBody(issueAcknowledgmentSchema),
  recoveryController.issueAcknowledgment
);
unifiedRecoveryRouter.post(
  '/cases/:caseId/acknowledgment',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER),
  validateBody(issueAcknowledgmentSchema),
  recoveryController.issueAcknowledgment
);
unifiedRecoveryRouter.post(
  '/cases/:caseId/investigation',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  validateBody(submitInvestigationReportSchema),
  recoveryController.submitInvestigationReport
);
unifiedRecoveryRouter.post(
  '/cases/:caseId/actions',
  requireRole(UserRole.GFASC_ADMIN, UserRole.GFASC_OFFICER, UserRole.INVESTIGATOR),
  validateBody(addRecoveryActionSchema),
  recoveryController.addRecoveryAction
);
unifiedRecoveryRouter.get('/cases/:id/report', recoveryController.getSummaryReport);
