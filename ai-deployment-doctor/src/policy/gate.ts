import type { DiagnosisResult, OwnershipResult, PolicyDecision } from "../types.js";
import type { BudgetGuard } from "../budget/guard.js";
import { APPROVED_REMEDIATION_IDS } from "../remediation/registry.js";

/** Approved remediation IDs: exactly the registry keys, so the policy gate
 * and the executor can never disagree about what may run. */
export const APPROVED_REMEDIATIONS: readonly string[] = APPROVED_REMEDIATION_IDS;

export function evaluatePolicy(diagnosis: DiagnosisResult | undefined, ownership: OwnershipResult | undefined, budget: BudgetGuard, state = "READY"): PolicyDecision {
  if (["SUCCEEDED", "CANCELLED", "FAILED_PERMANENT"].includes(state)) return { decision: "STOP_ESCALATE", allowed: false, reason: "Deployment is already terminal." };
  if (!diagnosis || !ownership) return { decision: "COLLECT_MORE_EVIDENCE", allowed: false, reason: "Diagnosis and ownership are required." };
  if (diagnosis.owner === "USER" || ownership.owner === "USER" || ["USER_CODE", "USER_CONFIG"].includes(diagnosis.classification)) return { decision: "STOP_ESCALATE", allowed: false, reason: "The evidence indicates a user-owned application/configuration problem." };
  if (!Number.isFinite(diagnosis.confidence) || !Number.isFinite(ownership.confidence) || diagnosis.confidence < 0.60 || ownership.confidence < 0.60) return { decision: "STOP_ESCALATE", allowed: false, reason: "Confidence is too low for automated mutation." };
  if (diagnosis.action === "COLLECT_EVIDENCE") return { decision: "COLLECT_MORE_EVIDENCE", allowed: false, reason: "Diagnosis explicitly requests more evidence." };
  if (diagnosis.action !== "AUTO_REMEDIATE" || !APPROVED_REMEDIATIONS.includes(diagnosis.remediationId)) return { decision: "COLLECT_MORE_EVIDENCE", allowed: false, reason: "No approved remediation was selected." };
  if (!budget.canRemediate(diagnosis.failureSignature)) return { decision: "STOP_ESCALATE", allowed: false, reason: "The remediation budget for this failure signature is exhausted." };
  return { decision: "AUTO_REMEDIATE_CANDIDATE", allowed: true, reason: "Ownership, confidence, remediation allowlist, deployment state, and budget checks passed." };
}
