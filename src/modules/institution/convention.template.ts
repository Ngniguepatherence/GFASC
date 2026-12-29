import crypto from 'crypto';

export interface ConventionArticle {
  number: number;
  titleFr: string;
  titleEn: string;
  bodyFr: string;
  bodyEn: string;
}

export interface ConventionBankInput {
  id: string;
  code: string;
  name: string;
  country: string;
  swiftCode?: string | null;
  licenseNumber?: string | null;
  regulatorAuthority?: string | null;
  hqAddress?: string | null;
  representativeName?: string | null;
  representativeTitle?: string | null;
  representativeEmail?: string | null;
  kybReference?: string | null;
  status: string;
  reviewedAt?: Date | string | null;
  createdAt?: Date | string | null;
}

export interface ConventionAcceptanceRecord {
  signed: boolean;
  signedAt?: string;
  signatoryName?: string;
  signatoryTitle?: string;
  city?: string;
  signedByEmail?: string;
  sealHash?: string;
  signatureMode?: 'TYPED' | 'DRAWN';
  signatureImage?: string;
}

export function buildBankConventionDocument(
  bank: ConventionBankInput,
  acceptance?: ConventionAcceptanceRecord | null
) {
  const effectiveDate = bank.reviewedAt
    ? new Date(bank.reviewedAt)
    : bank.createdAt
      ? new Date(bank.createdAt)
      : new Date();
  const year = effectiveDate.getFullYear();
  const conventionRef = `CONV-GFASC-${year}-${bank.code.toUpperCase()}`;

  const bankLegalName = bank.name;
  const bankAddress = bank.hqAddress || `Siège social — ${bank.country}`;
  const bankLicense = bank.licenseNumber || 'En cours de référencement réglementaire';
  const bankSwift = bank.swiftCode || '—';

  const articles: ConventionArticle[] = [
    {
      number: 1,
      titleFr: 'PRÉAMBULE',
      titleEn: 'RECITALS',
      bodyFr:
        'CONSIDÉRANT que GFASC Inc. est une société spécialisée dans la vérification, la confirmation et l’authentification de la capacité financière de candidats à l’immigration, aux études internationales et à la mobilité internationale ;\n' +
        'CONSIDÉRANT que l’Institution Financière partenaire émet des documents financiers (relevés de compte, attestations de solde, confirmations de dépôts) pour ses clients ;\n' +
        'CONSIDÉRANT que les Parties souhaitent établir un cadre formel, sécurisé et confidentiel de collaboration aux fins de lutte contre la fraude documentaire et d’authentification officielle des documents financiers ;\n' +
        'LES PARTIES CONVIENNENT DE CE QUI SUIT :',
      bodyEn:
        'WHEREAS GFASC Inc. is a company specialized in the verification, confirmation, and authentication of financial capacity for immigration, international study, and global mobility applicants;\n' +
        'WHEREAS the Partner Financial Institution issues financial documents (account statements, balance certificates, deposit confirmations) for its clients;\n' +
        'WHEREAS the Parties wish to establish a formal, secure, and confidential framework of collaboration to combat document fraud and ensure official authentication of financial documents;\n' +
        'NOW THEREFORE, THE PARTIES AGREE AS FOLLOWS:'
    },
    {
      number: 2,
      titleFr: 'OBJET',
      titleEn: 'PURPOSE',
      bodyFr:
        'La présente Convention a pour objet de définir les modalités par lesquelles GFASC Inc. peut solliciter et obtenir de l’Institution Financière partenaire la confirmation officielle de l’authenticité des documents financiers présentés par des candidats ayant préalablement signé une autorisation écrite (Mandat d’Autorisation de Vérification Financière).',
      bodyEn:
        'The purpose of this Agreement is to define the terms and conditions under which GFASC Inc. may request and obtain from the Partner Financial Institution official confirmation of the authenticity of financial documents submitted by applicants who have previously signed a written authorization (Financial Verification Authorization Mandate).'
    },
    {
      number: 3,
      titleFr: 'MODALITÉS DE COLLABORATION',
      titleEn: 'OPERATIONAL COOPERATION',
      bodyFr:
        '1. GFASC Inc. transmet à l’Institution Financière, via son portail chiffré dédié à la vérification financière, une demande officielle accompagnée du mandat signé par le client ainsi que des pièces justificatives soumises (relevés 6 mois, attestation de solde, coordonnées de compte).\n' +
        '2. L’Institution Financière vérifie l’authenticité de chaque pièce issue de ses livres, l’exactitude du solde disponible et l’absence de gage ou de blocage, puis émet une Lettre de Confirmation Bancaire (BCL) scellée numériquement.',
      bodyEn:
        '1. GFASC Inc. transmits to the Financial Institution, through its dedicated encrypted financial verification portal, an official verification request accompanied by the client-signed mandate and submitted supporting documents (6-month statements, balance certificate, account details).\n' +
        '2. The Financial Institution authenticates each document issued from its records, verifies the available balance and the absence of any lien or restriction, and issues a digitally sealed Bank Confirmation Letter (BCL).'
    },
    {
      number: 4,
      titleFr: 'DILIGENCE ET DÉLAIS DE RÉPONSE',
      titleEn: 'DUE DILIGENCE AND RESPONSE TIME',
      bodyFr:
        'L’Institution Financière s’engage à traiter les demandes d’authentification documentaire et de confirmation financière avec diligence et dans un délai indicatif maximal de quarante-huit (48) heures ouvrables à compter de la réception complète du dossier sur le portail sécurisé de GFASC Inc.',
      bodyEn:
        'The Financial Institution undertakes to process document authentication and financial confirmation requests diligently and within an indicative maximum timeframe of forty-eight (48) business hours from receipt of the complete file on the secure GFASC Inc. portal.'
    },
    {
      number: 5,
      titleFr: 'CONFIDENTIALITÉ',
      titleEn: 'CONFIDENTIALITY',
      bodyFr:
        'Les Parties s’engagent à maintenir la plus stricte confidentialité sur l’ensemble des données personnelles, documents financiers, mandats, soldes et échanges traités dans le cadre de la présente Convention, dans le respect des lois applicables en matière de secret professionnel et bancaire, de protection des données personnelles et de lutte contre le blanchiment de capitaux et le financement du terrorisme (LBC/FT).',
      bodyEn:
        'The Parties undertake to maintain strict confidentiality over all personal data, financial documents, mandates, balances, and communications processed under this Agreement, in full compliance with applicable laws governing banking and professional secrecy, personal data protection, and Anti-Money Laundering / Counter-Terrorism Financing (AML/CFT).'
    },
    {
      number: 6,
      titleFr: 'DROIT D’AUDIT',
      titleEn: 'RIGHT OF AUDIT',
      bodyFr:
        'Chaque Partie reconnaît à l’autre le droit de vérifier, sur préavis raisonnable et dans le strict respect du secret bancaire, le respect des procédures de sécurité, de traçabilité (journaux d’audit immuables et empreintes cryptographiques SHA-256) et de conformité prévues par la présente Convention.',
      bodyEn:
        'Each Party grants the other the right to verify, upon reasonable notice and in strict compliance with banking secrecy, adherence to the security procedures, traceability controls (immutable audit logs and SHA-256 cryptographic fingerprints), and compliance standards set forth in this Agreement.'
    },
    {
      number: 7,
      titleFr: 'CONTREPARTIE FINANCIÈRE',
      titleEn: 'FINANCIAL CONSIDERATION',
      bodyFr:
        'En contrepartie des services de vérification fournis par l’Institution Financière, les Parties conviennent qu’une contrepartie financière de vingt-cinq dollars canadiens (25,00 $ CAD) ou son équivalent dans la devise du compte pourra être perçue selon les modalités définies d’un commun accord avec le candidat dans le mandat d’autorisation soumis via la plateforme de GFASC Inc.',
      bodyEn:
        'In consideration of the verification services provided by the Financial Institution, the Parties agree that financial compensation of twenty-five Canadian dollars (CAD $25.00), or its equivalent in the account currency, may be collected in accordance with the terms mutually agreed upon with the applicant and set out in the authorization mandate submitted through the GFASC Inc. platform.'
    },
    {
      number: 8,
      titleFr: 'CAS DE FRAUDE',
      titleEn: 'CASE OF FRAUD',
      bodyFr:
        'En cas de détection d’un document falsifié, altéré, usurpé ou non conforme aux écritures de l’Institution Financière, celle-ci s’engage à signaler immédiatement l’anomalie sur le portail de GFASC Inc. (« Signaler anomalie / Faux ») afin que GFASC Inc. procède au blocage immédiat du dossier, à l’alerte conformité et, le cas échéant, à la conservation des preuves techniques horodatées.',
      bodyEn:
        'In the event a forged, altered, misrepresented, or non-conforming document is detected against the Financial Institution’s records, the Institution undertakes to immediately report the anomaly on the GFASC Inc. portal ("Flag Anomaly / Forgery") so that GFASC Inc. can immediately halt the application, trigger a compliance alert, and preserve timestamped technical evidence.'
    },
    {
      number: 9,
      titleFr: 'LIMITATION DE RESPONSABILITÉ',
      titleEn: 'LIMITATION OF LIABILITY',
      bodyFr:
        'La responsabilité de chaque Partie est limitée aux dommages directs résultant d’une faute lourde, d’une négligence caractérisée ou d’un manquement intentionnel à ses obligations contractuelles. GFASC Inc. confirme exclusivement l’authenticité financière constatée à la date de vérification et n’intervient en aucun cas dans la décision souveraine des autorités d’immigration ou des établissements d’enseignement.',
      bodyEn:
        'Each Party’s liability shall be limited to direct damages resulting from gross negligence, willful misconduct, or intentional breach of contractual obligations. GFASC Inc. confirms solely the financial authenticity verified as of the verification date and plays no role in the sovereign decisions of immigration authorities or educational institutions.'
    },
    {
      number: 10,
      titleFr: 'DURÉE ET RÉSILIATION',
      titleEn: 'TERM AND TERMINATION',
      bodyFr:
        'La présente Convention entre en vigueur à la date de la dernière signature apposée par les Parties pour une durée initiale de deux (2) années, renouvelable par tacite reconduction, sauf dénonciation par l’une des Parties moyennant un préavis écrit de trente (30) jours calendaires.',
      bodyEn:
        'This Agreement shall enter into force on the date of the last signature affixed by the Parties for an initial term of two (2) years, automatically renewable for successive terms unless terminated by either Party upon thirty (30) calendar days prior written notice.'
    },
    {
      number: 11,
      titleFr: 'SIGNATURES ET FORCE PROBANTE',
      titleEn: 'SIGNATURES AND EVIDENTIARY VALUE',
      bodyFr:
        'La présente Convention est établie en versions française et anglaise, les deux textes faisant également foi. Son acceptation et sa contresignature électronique sur le portail sécurisé de GFASC Inc., assorties d’un scellement cryptographique SHA-256 et d’un horodatage immuable en journal d’audit, valent signature originale engageant pleinement les deux Parties.',
      bodyEn:
        'This Agreement is executed in French and English versions, both texts being equally authentic. Its electronic acceptance and countersignature on the secure GFASC Inc. portal, backed by a SHA-256 cryptographic seal and an immutable audit-log timestamp, shall constitute a legally binding original signature of both Parties.'
    }
  ];

  const payloadForHash = [
    conventionRef,
    bank.id,
    bankLegalName,
    bankLicense,
    bankSwift,
    articles.map(a => `${a.number}:${a.titleFr}`).join('|')
  ].join('::');

  const contractHash =
    'SHA256-' +
    crypto.createHash('sha256').update(payloadForHash).digest('hex').slice(0, 20).toUpperCase();

  return {
    conventionRef,
    version: 'GFASC-CONV-2026.2',
    effectiveDate: effectiveDate.toISOString(),
    contractHash,
    gfascParty: {
      legalName: 'GFASC Inc.',
      jurisdiction: 'Canada (Constitution fédérale)',
      jurisdictionEn: 'Canada (Federal Incorporation)',
      address: 'Bathurst, Nouveau-Brunswick, Canada',
      addressEn: 'Bathurst, New Brunswick, Canada',
      representativeName: 'Direction Conformité & Partenariats',
      representativeNameEn: 'Compliance & Partnerships Division',
      representativeTitle: 'GFASC Inc.',
      email: 'verification@gfasc.ca'
    },
    bankParty: {
      id: bank.id,
      code: bank.code,
      legalName: bankLegalName,
      country: bank.country,
      hqAddress: bankAddress,
      licenseNumber: bankLicense,
      regulatorAuthority: bank.regulatorAuthority || '—',
      swiftCode: bankSwift,
      kybReference: bank.kybReference || bank.code,
      representativeName: bank.representativeName || 'Représentant Légal',
      representativeTitle: bank.representativeTitle || 'Direction Conformité',
      representativeEmail: bank.representativeEmail || '—',
      status: bank.status
    },
    articles,
    acceptance: acceptance || { signed: false }
  };
}
