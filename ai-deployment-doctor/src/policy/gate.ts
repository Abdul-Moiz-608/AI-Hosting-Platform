import type { DiagnosisResult, OwnershipResult, PolicyDecision } from "../types.js";
import type { BudgetGuard } from "../budget/guard.js";
export const APPROVED_REMEDIATIONS = [
  "VERIFY_RUNTIME_REQUIREMENT","VERIFY_RUNTIME_VERSION","VERIFY_PACKAGE_MANAGER","REVIEW_GENERATED_UNIT","REVIEW_EXEC_START",
  "REVIEW_WORKING_DIRECTORY","COLLECT_EXECUTABLE_EVIDENCE","COLLECT_STARTUP_EVIDENCE","COLLECT_PORT_HEALTH_EVIDENCE",
  "COLLECT_DEPENDENCY_EVIDENCE","REVIEW_ENVIRONMENT_PRESENCE","RESTART_OWNED_SERVICE","RETRY_FAILED_STEP",
  "REBUILD_DEPLOYMENT_ARTIFACTS","RELEASE_STALE_PORT","REMOVE_STALE_PROCESS","RESTART_OWNED_CONTAINER","RELOAD_REVERSE_PROXY",
  "REPAIR_RELEASE_SYMLINK","REPAIR_VOLUME_MOUNT","RETRY_TRANSIENT_NETWORK","REFRESH_DEPLOYMENT_STATE",
] as const;
export function evaluatePolicy(diagnosis: DiagnosisResult|undefined, ownership: OwnershipResult|undefined, budget: BudgetGuard, state = "READY"): PolicyDecision {
  if (["SUCCEEDED","CANCELLED","FAILED_PERMANENT"].includes(state)) return {decision:"STOP_ESCALATE",allowed:false,reason:"Deployment is already terminal."};
  if (!diagnosis || !ownership) return {decision:"COLLECT_MORE_EVIDENCE",allowed:false,reason:"Diagnosis and ownership are required."};
  if (diagnosis.owner === "USER" || ownership.owner === "USER" || ["USER_CODE","USER_CONFIG"].includes(diagnosis.classification)) return {decision:"STOP_ESCALATE",allowed:false,reason:"The evidence indicates a user-owned application/configuration problem."};
  if (!Number.isFinite(diagnosis.confidence) || !Number.isFinite(ownership.confidence) || diagnosis.confidence < 0.60 || ownership.confidence < 0.60) return {decision:"STOP_ESCALATE",allowed:false,reason:"Confidence is too low for automated mutation."};
  if (diagnosis.action === "COLLECT_EVIDENCE") return {decision:"COLLECT_MORE_EVIDENCE",allowed:false,reason:"Diagnosis explicitly requests more evidence."};
  if (diagnosis.action !== "AUTO_REMEDIATE" || !APPROVED_REMEDIATIONS.includes(diagnosis.remediationId as any)) return {decision:"COLLECT_MORE_EVIDENCE",allowed:false,reason:"No approved remediation was selected."};
  if (!budget.canRemediate(diagnosis.failureSignature)) return {decision:"STOP_ESCALATE",allowed:false,reason:"The remediation budget for this failure signature is exhausted."};
  return {decision:"AUTO_REMEDIATE_CANDIDATE",allowed:true,reason:"Ownership, confidence, remediation allowlist, deployment state, and budget checks passed."};
}
