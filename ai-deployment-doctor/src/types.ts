export type Owner = "LAUNCHFORGE" | "INFRA" | "USER";
export const FAILURE_CLASSIFICATIONS = [
  "USER_CODE", "USER_CONFIG", "DEPENDENCY", "RUNTIME", "ENVIRONMENT", "PERMISSION", "FILESYSTEM",
  "NETWORK", "DNS", "TLS", "DATABASE", "CACHE", "PROCESS", "SYSTEMD", "GUNICORN", "UVICORN",
  "NGINX", "DOCKER", "SERVER", "LAUNCHFORGE_ENGINE", "UNKNOWN", "PORT_CONFLICT", "PROCESS_CONFLICT",
  "STALE_DEPLOYMENT", "VOLUME_FAILURE", "REVERSE_PROXY_FAILURE", "FIREWALL_OR_CONNECTIVITY_FAILURE",
  "APPLICATION_STARTUP_FAILURE", "CONFIGURATION_FAILURE", "DEPLOYMENT_ORCHESTRATION_FAILURE",
] as const;
export type FailureClassification = typeof FAILURE_CLASSIFICATIONS[number];
export type DoctorStatus =
  | "STARTED" | "CONTEXT_BUILT" | "AUDITING" | "CLEAN" | "KNOWN_ISSUE" | "DIAGNOSING"
  | "POLICY_DECISION" | "PRE_VALIDATING" | "REMEDIATING" | "POST_VALIDATING" | "DEPLOYMENT_RESUMED"
  | "CANARY_CHECK" | "PROMOTING" | "RECOVERING" | "COLLECTING_EVIDENCE" | "USER_ACTION_REQUIRED"
  | "ESCALATED" | "VERIFIED" | "ROLLED_BACK" | "COMPLETED" | "WAITING_FOR_NEXT_STEP" | "UNAVAILABLE" | "FAILED";
export interface Finding { type: string; severity: string; component: string; evidence: string[]; ownerHint?: Owner; }
export interface AuditResult { clean: boolean; findings: Finding[]; }
export interface OwnershipResult { owner: Owner; confidence: number; reason: string; evidence: string[]; }
export interface DiagnosisResult {
  rootCause: string; classification: FailureClassification; owner: Owner; confidence: number;
  failureSignature: string; action: "AUTO_REMEDIATE" | "COLLECT_EVIDENCE" | "STOP";
  remediationId: string; reason: string; evidence: string[];
  /** Exact next action when no approved fix applies/fixes are exhausted. */
  nextAction?: string;
}
export interface PolicyDecision {
  decision: "CONTINUE_EXISTING_DEPLOYMENT" | "AUTO_REMEDIATE_CANDIDATE" | "COLLECT_MORE_EVIDENCE" | "STOP_ESCALATE";
  reason: string; allowed: boolean;
}
export type DoctorOutcome = "SUCCESS" | "USER_ACTION_REQUIRED" | "ESCALATED" | "FAILED" | "ROLLED_BACK";
/** Honest Doctor mode: deterministic (no LLM key needed, fully capable for
 * known signatures) vs LLM-assisted for unknown failures. Never carries a key. */
export interface DoctorMode {
  mode: "deterministic" | "llm";
  provider: string;
  model: string;
  llmConfigured: boolean;
  /** Provider pool status (names/models/health only, never keys). */
  providers?: Array<{ name: string; provider: string; model: string;
    healthy: boolean; cooldownUntil?: string; lastErrorStatus?: number }>;
  /** Set when an LLM was configured but unreachable/invalid and the Doctor
   * fell back to deterministic diagnosis instead of escalating. */
  fallbackReason?: string;
}
export interface ValidationResult {
  passed: boolean; summary: string; owner?: Owner;
  checks?: Array<{ name: string; passed: boolean; detail?: string }>;
  limitation?: string;
}
export interface EvidenceBundle {
  collectedAt?: string; exitCode?: number | null; signal?: number | null; failedStepId?: string;
  failedStepTitle?: string; failedCommandReference?: string; failedCommand?: string; stdout?: string; stderr?: string;
  stdoutTail?: string; stderrTail?: string; failureContext?: Record<string, unknown>; serviceStatus?: string;
  journalTail?: string; processStatus?: string; portStatus?: string; runtimeVersion?: string; workingDirectory?: string;
  relevantFiles?: string[]; generatedArtifacts?: unknown[]; artifactValidation?: Record<string, unknown>;
  /** Structured start-service diagnostics from Python: rootCause,
   * classification, signature, journalExcerpt/root-cause lines, triedFixes,
   * nextAction (snake_case fields as produced by the step runner). */
  diagnostics?: Record<string, unknown>;
  permissions?: string; environmentPresence?: Record<string, unknown>; lastKnownGoodDeploymentEvent?: string;
  rollbackAvailable?: boolean; deploymentState?: string; bounded?: boolean;
}
export interface OperationResult { succeeded: boolean; summary: string; data?: Record<string, unknown>; }
export interface DeploymentResult { succeeded: boolean; deploymentRunId?: string; summary: string; data?: Record<string, unknown>; }
export interface DoctorRequestLike {
  deploymentJobId: string; serverId?: string | null; serviceName?: string | null; plan?: unknown;
  currentFailure?: unknown; deploymentRunId?: string; publicUrl?: string | null; failedStepId?: string | null;
}
export interface DoctorExecutor {
  preValidate(request: DoctorRequestLike): Promise<ValidationResult>;
  collectEvidence(request: DoctorRequestLike): Promise<EvidenceBundle>;
  applyRemediation(remediationId: string, request: DoctorRequestLike): Promise<OperationResult>;
  postValidate(request: DoctorRequestLike): Promise<ValidationResult>;
  resumeDeployment(request: DoctorRequestLike): Promise<DeploymentResult>;
  canaryCheck(request: DoctorRequestLike): Promise<ValidationResult>;
  promote(request: DoctorRequestLike): Promise<OperationResult>;
  restart(request: DoctorRequestLike): Promise<OperationResult>;
  healthCheck(request: DoctorRequestLike): Promise<ValidationResult>;
  rollback(request: DoctorRequestLike): Promise<OperationResult>;
}
export interface DoctorAuditEvent {
  type: string; deploymentJobId: string; serverId?: string | null; timestamp: string; state: DoctorStatus | string;
  failureSignature?: string; owner?: Owner; confidence?: number; decision?: string; remediationId?: string;
  result?: string; cycle?: number; data?: Record<string, unknown>;
}
export interface ExplainabilityReport {
  outcome: DoctorOutcome; whatHappened: string; rootCause: string; owner: string; evidence: string[];
  changed: string[]; whyChanged: string; verificationResult: string; nextAction: string;
  mode?: DoctorMode;
}
export interface DoctorResult {
  deploymentJobId: string; status: DoctorStatus; context: Record<string, unknown>; audit: AuditResult;
  diagnosis?: DiagnosisResult; ownership?: OwnershipResult; policy?: PolicyDecision; failureSignature?: string;
  mode?: DoctorMode;
  remediationId?: string; error?: string; outcome?: DoctorOutcome; evidence?: EvidenceBundle[];
  verification?: ValidationResult; report?: ExplainabilityReport; auditTrail?: DoctorAuditEvent[]; limitation?: string;
}
