// src/types.ts

// ── Health ────────────────────────────────────────────────────────────────
export type ServiceHealth = {
  status: string;
  service?: string;
};

export type HealthPayload = {
  dashboard: { status: string };
  shepherdApi: ServiceHealth;
  shepherdCorgi: ServiceHealth;
};

// ── Endpoint monitoring ───────────────────────────────────────────────────
export type MonitorStatus =
  | 'ok' | 'cert-mismatch' | 'unreachable' | 'unmonitored' | 'pending' | 'partial-success';

export type MonitorEndpoint = {
  host: string;
  port: number;
  protocol: 'https' | 'tls';
};

/** A previously-archived version of a cert whose fingerprint matches what an
 * endpoint actually served — identifies a stale install (e.g. a hook that
 * never reloaded the service) instead of leaving the mismatch unexplained. */
export type MatchedArchiveVersion = {
  ordinal: string;
  issuedAt?: string;
  notAfter?: string;
  currentIssuedAt?: string;
};

/** Diagnostic detail for a single monitored endpoint: what was dialed, what
 * was seen. */
export type EndpointCheckResult = {
  host: string;
  port: number;
  sni: string;
  resolvedAddr?: string;
  seenFingerprint?: string;
  seenCommonName?: string;
  seenSanNames: string[];
  chainTrusted?: boolean;
  status: MonitorStatus;
  error?: string;
  matchedArchiveVersion?: MatchedArchiveVersion;
};

export type MonitorResult = {
  status: MonitorStatus;
  checkedAt?: string;
  seenFingerprint?: string;
  error?: string;
  endpoints?: EndpointCheckResult[];
};

// ── Flock (Corgi + certs) ─────────────────────────────────────────────────
export type InstallIssue = {
  reason: string;
  since: number;
  attempts: number;
};

export type FlockCert = {
  name: string;
  lifetimeDays: number;
  status: 'ok' | 'not-ok';
  sanNames: string[];
  fingerprint256?: string;
  validTo?: string;
  monitor?: MonitorResult;
  installIssue?: InstallIssue;
};

export type CorgiState = {
  name: string;
  url: string;
  status: 'reachable' | 'unreachable' | 'unknown';
  lastPolledAt?: string;
  error?: string;
  flock: FlockCert[];
};

export type FlockPayload = {
  corgis: CorgiState[];
};

// ── Cert store ────────────────────────────────────────────────────────────
export type CertStoreAssignment = {
  corgi: string;
  ca: string;
  domain?: string;
  renewBeforeDays?: number;
};

/** Shepherd's own copy of a cert, as reported by GET /admin/certstore
 * (shepherd/src/types.rs CertStoreEntry) -- not what corgi actually has
 * installed/serving (see FlockCert for that). `certName` is added by the
 * dashboard BFF; everything else is exactly what shepherd serializes. */
export type CertStoreEntry = {
  name: string;
  certName: string;
  fingerprint256?: string;
  validTo?: string;
  expiresInDays?: number;
  subject?: string;
  assignment?: CertStoreAssignment;
  /** When Shepherd will renew because of the CA's ARI window; absent without a usable window. */
  ariRenewAt?: string | null;
};

export type CertStorePayload = {
  certStoreDir: string;
  entries: CertStoreEntry[];
};

// ── Assignments ───────────────────────────────────────────────────────────
export type AssignmentValidation = {
  type?: 'auto' | 'none-01' | 'http-01' | 'dns-01';
  methods?: {
    'dns-01'?: {
      provider?: string;
      providerConfig?: Record<string, unknown>;
    };
    'http-01'?: Record<string, unknown>;
    'none-01'?: Record<string, unknown>;
  };
};

export type Assignment = {
  corgi: string;
  certName: string;
  ca?: string;
  caTarget?: string;
  letsEncryptTarget?: string;
  domain?: string;
  identityUri?: string;
  sans?: string[];
  renewBeforeDays?: number;
  days?: number;
  fingerprint256?: string;
  validation?: AssignmentValidation;
  monitor?: MonitorEndpoint;
  hooks?: string[];
};

export type AssignmentsPayload = {
  assignments: Assignment[];
};

export type ShepherdConfigSummary = {
  cas: Array<{
    name: string;
    protocol: string;
    provider?: string | null;
    defaultValidation?: string | null;
    validationProviders?: Record<string, string>;
  }>;
};

// ── CA config ─────────────────────────────────────────────────────────────
export type CaDetail = {
  name: string;
  protocol: string;
  provider?: string | null;
  directoryUrl?: string;
  accountEmail?: string;
  accountKeyPath?: string;
  renewBeforeDays?: number | null;
  days?: number | null;
  defaultValidation?: string | null;
  supportedValidations?: string[];
  validationDns01Provider?: string | null;
  validationDns01DdnsKey?: string | null;
  validationDns01PropagationDelaySeconds?: number | null;
  tlsCertPath?: string | null;
  tlsKeyPath?: string | null;
  tlsCaPath?: string | null;
  insecureSkipVerify?: boolean;
};

export type CasPayload = { cas: CaDetail[] };

// ── Vigil CA ──────────────────────────────────────────────────────────────
export type VigilCAInfo = {
  subject: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
  certPem?: string;
};

export type VigilCAPayload = {
  rootCA: VigilCAInfo;
};

export type VigilIssuedCert = {
  id: string;
  serialNumber: string;
  subject: string;
  fingerprint256: string;
  validFrom: string;
  validTo: string;
  issuedAt: string;
  revoked: boolean;
  revokedAt?: string;
};

export type VigilCertsPayload = {
  certificates: VigilIssuedCert[];
  stats: { total: number; active: number; revoked: number };
};

// ── Cert X509 details (server-parsed from PEM) ───────────────────────────
export type CertX509Details = {
  pem: string;
  subject: string;
  issuer: string;
  subjectAltName: string | null;
  validFrom: string;
  validTo: string;
  serialNumber: string;
  fingerprint: string;
  fingerprint256: string;
  ca: boolean;
};

// ── Cert detail (derived client-side) ────────────────────────────────────
export type CertDetail = {
  certName: string;
  corgi: string;
  ca: string;
  domain: string;
  sanNames: string[];
  daysLeft: number;
  validTo: string;
  status: 'ok' | 'not-ok' | 'expiring';
  fingerprint256: string;
};

export type RenewalTraceEntry = {
  at: string;
  step: string;
  detail?: string;
  identifier?: string;
  status?: string;
};

export type LastRenewalJob = {
  id: string;
  certName: string;
  phase: string;
  startedAt: string;
  updatedAt: number; // Unix epoch seconds
  error?: string;
  result?: { issued: boolean; changed: boolean; fingerprint256?: string };
  trace: RenewalTraceEntry[];
  // Present on active (non-terminal) jobs
  currentDomain?: string | null;
  domainStatus?: Record<string, string>;
  domains?: string[];
};

// ── Cert Viewer ───────────────────────────────────────────────────────────

export type CertField = {
  label: string;
  value: string | string[];
  display?: 'mono' | 'hex' | 'pills' | 'text';
  critical?: boolean;
};

export type CertSection = {
  title: string;
  fields: CertField[];
  subsections?: CertSection[];
};

export type ParsedCertFull = {
  pem: string;
  textView: string;
  daysLeft: number;
  sections: CertSection[];
};

export type CertChainEntry = {
  index: number;
  role: 'leaf' | 'intermediate';
  commonName: string;
  validTo: string;
  cert: ParsedCertFull;
};

export type RootEntry = {
  role: 'root';
  commonName: string;
  received: false;
};

export type CertChainPayload = {
  host: string;
  port: number;
  chain: CertChainEntry[];
  root: RootEntry;
};

// ── Rate limits ───────────────────────────────────────────────────────────

export type DomainQuotaStatus = {
  registeredDomain: string;
  ca: string;
  issued: number;
  limit: number;
  windowDays: number;
  nextSlotAt: string | null;
};

export type IdentifierSetQuotaStatus = {
  certName: string;
  sans: string[];
  ca: string;
  issued: number;
  limit: number;
  windowDays: number;
  nextSlotAt: string | null;
};

export type RateLimitsPayload = {
  domainQuotas: DomainQuotaStatus[];
  identifierSetQuotas: IdentifierSetQuotaStatus[];
};
