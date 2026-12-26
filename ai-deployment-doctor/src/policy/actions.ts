import { FAILURE_CLASSIFICATIONS, type DoctorRequestLike, type FailureClassification, type Owner } from "../types.js";
export const ALLOWED_ACTIONS = ["collect_evidence","verify_runtime","verify_package_manager","review_service_unit","review_working_directory","restart_service","apply_remediation"] as const;
export type AllowedAction = typeof ALLOWED_ACTIONS[number];
export interface ActionProposal { action: AllowedAction; classification: FailureClassification; resource: { deploymentJobId: string; serverId?: string | null; serviceName?: string }; risk: "LOW"|"MEDIUM"|"HIGH"; requiresApproval: boolean; }
export interface ActionAuthorization { allowed: boolean; reason: string; }
const mutableOwners = new Set<Owner>(["LAUNCHFORGE","INFRA"]);
export function authorizeAction(proposal: unknown, request: DoctorRequestLike, owner: Owner, approved: boolean): ActionAuthorization {
  if (!proposal || typeof proposal !== "object") return { allowed:false, reason:"Action proposal must be an object." };
  const p = proposal as Record<string, any>; const r = p.resource as Record<string, any> | undefined;
  if (!ALLOWED_ACTIONS.includes(p.action)) return { allowed:false, reason:"Action is not allowlisted." };
  if (!FAILURE_CLASSIFICATIONS.includes(p.classification)) return { allowed:false, reason:"Action classification is invalid." };
  if (!r || r.deploymentJobId !== request.deploymentJobId) return { allowed:false, reason:"Action resource is not owned by this deployment job." };
  if (r.serverId != null && r.serverId !== request.serverId) return { allowed:false, reason:"Action server is not owned by this deployment job." };
  if (!mutableOwners.has(owner)) return { allowed:false, reason:"USER-owned failures cannot be mutated automatically." };
  if (!["LOW","MEDIUM","HIGH"].includes(p.risk) || typeof p.requiresApproval !== "boolean") return { allowed:false, reason:"Invalid risk or approval metadata." };
  if (p.action === "restart_service" && !r.serviceName) return { allowed:false, reason:"A plan-owned service is required for restart." };
  if (p.requiresApproval && !approved) return { allowed:false, reason:"Explicit approval is required for this action." };
  return { allowed:true, reason:"Action passed scope, ownership, allowlist, risk, and approval checks." };
}
