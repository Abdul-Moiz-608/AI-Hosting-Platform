import type { DoctorExecutor, DoctorRequestLike, OperationResult, ValidationResult, FailureClassification, EvidenceBundle } from "../types.js";
import { authorizeAction, type AllowedAction } from "../policy/actions.js";

export interface RemediationDefinition {
  id: string; title: string; description: string; mutates: boolean;
  /** evidence = read-only collection/validation (never a fix by itself);
   * wait = bounded wait then retry; mutating = approved server change. */
  kind: "evidence" | "wait" | "mutating";
  action: AllowedAction; risk: "LOW" | "MEDIUM" | "HIGH"; requiresApproval: boolean;
  precondition: (r: DoctorRequestLike, e: DoctorExecutor) => Promise<ValidationResult>;
  apply: (r: DoctorRequestLike, e: DoctorExecutor) => Promise<OperationResult>;
  postcondition: (r: DoctorRequestLike, e: DoctorExecutor) => Promise<ValidationResult>;
}

const EVIDENCE_ONLY = new Set([
  "COLLECT_EXECUTABLE_EVIDENCE", "COLLECT_STARTUP_EVIDENCE", "COLLECT_PORT_HEALTH_EVIDENCE",
  "COLLECT_DEPENDENCY_EVIDENCE", "VERIFY_RUNTIME_REQUIREMENT", "VERIFY_RUNTIME_VERSION",
  "VERIFY_PACKAGE_MANAGER", "REVIEW_GENERATED_UNIT", "REVIEW_EXEC_START",
  "REVIEW_WORKING_DIRECTORY", "REVIEW_ENVIRONMENT_PRESENCE",
]);
const WAIT_ONLY = new Set(["WAIT_AND_RETRY"]);

const actionFor = (id: string): AllowedAction =>
  id.startsWith("COLLECT_") ? "collect_evidence"
  : id.startsWith("VERIFY_RUNTIME") ? "verify_runtime"
  : id === "VERIFY_PACKAGE_MANAGER" ? "verify_package_manager"
  : id === "REVIEW_GENERATED_UNIT" || id === "REVIEW_EXEC_START" ? "review_service_unit"
  : id === "REVIEW_WORKING_DIRECTORY" ? "review_working_directory"
  : "apply_remediation";

const safe = (id: string, title: string, description: string,
              action: AllowedAction = actionFor(id)): RemediationDefinition => ({
  id, title, description,
  mutates: !EVIDENCE_ONLY.has(id) && !WAIT_ONLY.has(id),
  kind: EVIDENCE_ONLY.has(id) ? "evidence" : WAIT_ONLY.has(id) ? "wait" : "mutating",
  action,
  risk: id.startsWith("RETRY") || id.startsWith("REBUILD") || id === "ADD_SWAP" ? "MEDIUM" : "LOW",
  requiresApproval: !id.startsWith("COLLECT_"),
  precondition: async (r, e) => e.preValidate(r),
  apply: async (r, e) => e.applyRemediation(id, r),
  postcondition: async (r, e) => e.postValidate(r),
});

const restart: RemediationDefinition = {
  id: "RESTART_OWNED_SERVICE", title: "Restart owned service",
  description: "Restart only the deployment-owned service and verify it.",
  mutates: true, kind: "mutating", action: "restart_service", risk: "MEDIUM",
  requiresApproval: true,
  precondition: (r, e) => e.preValidate(r),
  apply: (r, e) => e.restart(r),
  postcondition: (r, e) => e.healthCheck(r),
};

/**
 * Approved remediation registry. IDs mirror app/command_policy.py: Python
 * re-derives typed parameters from the plan + stored failure and renders
 * the fixed template; the Doctor/LLM only ever selects an ID.
 */
export const REMEDIATION_REGISTRY: ReadonlyMap<string, RemediationDefinition> = new Map([
  ["RESTART_OWNED_SERVICE", restart],
  ["VERIFY_RUNTIME_REQUIREMENT", safe("VERIFY_RUNTIME_REQUIREMENT", "Verify runtime requirement", "Validate the runtime requirement against server capabilities.")],
  ["VERIFY_RUNTIME_VERSION", safe("VERIFY_RUNTIME_VERSION", "Verify runtime version", "Validate the required runtime version.")],
  ["VERIFY_PACKAGE_MANAGER", safe("VERIFY_PACKAGE_MANAGER", "Verify package manager", "Validate package-manager availability.")],
  ["REVIEW_GENERATED_UNIT", safe("REVIEW_GENERATED_UNIT", "Review generated unit", "Validate generated service metadata.")],
  ["REVIEW_EXEC_START", safe("REVIEW_EXEC_START", "Review ExecStart", "Validate executable/start metadata.")],
  ["REVIEW_WORKING_DIRECTORY", safe("REVIEW_WORKING_DIRECTORY", "Review working directory", "Validate release and working-directory state.")],
  ["COLLECT_EXECUTABLE_EVIDENCE", safe("COLLECT_EXECUTABLE_EVIDENCE", "Collect executable evidence", "Collect bounded executable evidence.")],
  ["COLLECT_STARTUP_EVIDENCE", safe("COLLECT_STARTUP_EVIDENCE", "Collect startup evidence", "Collect bounded process/service evidence.")],
  ["COLLECT_PORT_HEALTH_EVIDENCE", safe("COLLECT_PORT_HEALTH_EVIDENCE", "Collect port evidence", "Collect bounded port/process/health evidence.")],
  ["COLLECT_DEPENDENCY_EVIDENCE", safe("COLLECT_DEPENDENCY_EVIDENCE", "Collect dependency evidence", "Collect bounded dependency evidence.")],
  ["REVIEW_ENVIRONMENT_PRESENCE", safe("REVIEW_ENVIRONMENT_PRESENCE", "Review environment presence", "Validate required variable presence without values.")],
  ["RETRY_FAILED_STEP", safe("RETRY_FAILED_STEP", "Retry failed step", "Retry only the correlated failed deployment step after fresh validation.")],
  ["REBUILD_DEPLOYMENT_ARTIFACTS", safe("REBUILD_DEPLOYMENT_ARTIFACTS", "Rebuild deployment artifacts", "Rebuild generated deployment artifacts using the trusted plan.")],
  ["RELEASE_STALE_PORT", safe("RELEASE_STALE_PORT", "Release stale deployment port", "Release only a stale port reservation proven to belong to this deployment.")],
  ["REMOVE_STALE_PROCESS", safe("REMOVE_STALE_PROCESS", "Remove stale process", "Stop only a process proven to belong to the stale deployment.")],
  ["RESTART_OWNED_CONTAINER", safe("RESTART_OWNED_CONTAINER", "Restart owned container", "Restart only the deployment-owned container.")],
  ["RELOAD_REVERSE_PROXY", safe("RELOAD_REVERSE_PROXY", "Reload reverse proxy", "Reload proxy only after configuration validation.")],
  ["REPAIR_RELEASE_SYMLINK", safe("REPAIR_RELEASE_SYMLINK", "Repair release pointer", "Repair the deployment-owned release pointer.")],
  ["REPAIR_VOLUME_MOUNT", safe("REPAIR_VOLUME_MOUNT", "Repair volume mount", "Repair only deployment-owned volume state.")],
  ["RETRY_TRANSIENT_NETWORK", safe("RETRY_TRANSIENT_NETWORK", "Retry transient network operation", "Retry a bounded transient network operation.")],
  ["REFRESH_DEPLOYMENT_STATE", safe("REFRESH_DEPLOYMENT_STATE", "Refresh deployment state", "Reconcile server and orchestrator state before retry.")],
  ["INSTALL_SYSTEM_TOOL", safe("INSTALL_SYSTEM_TOOL", "Install known system tool", "Install a known system tool (caddy, nginx, node, ...) from distribution packages.")],
  ["ENSURE_PACKAGE_MANAGER", safe("ENSURE_PACKAGE_MANAGER", "Ensure package manager", "Ensure/verify the project package manager via its strategy chain (corepack/npm-global or pip); fall back to npm/pip if needed.")],
  ["REINSTALL_VENV_TOOL", safe("REINSTALL_VENV_TOOL", "Reinstall venv tool", "Reinstall declared dependencies into the release virtualenv (uvicorn/gunicorn).")],
  ["REPAIR_PERMISSIONS", safe("REPAIR_PERMISSIONS", "Repair permissions", "Repair deployment directory ownership for the service identity.")],
  ["CLEAN_DISK", safe("CLEAN_DISK", "Clean disk", "Free LaunchForge scratch, apt cache and journal space.")],
  ["ADD_SWAP", safe("ADD_SWAP", "Add swap", "Ensure a 2 GB swap file for memory pressure (OOM).")],
  ["RELOAD_PROXY", safe("RELOAD_PROXY", "Reload managed proxy", "Reload the active managed reverse proxy (caddy/nginx).")],
  ["REPAIR_RELEASE_POINTER", safe("REPAIR_RELEASE_POINTER", "Repair release pointer", "Repair the current-release symlink to this release.")],
  ["WAIT_AND_RETRY", safe("WAIT_AND_RETRY", "Wait and retry", "Wait out a transient lock/network/ACME condition, then retry.")],
  ["REPAIR_SERVICE_IDENTITY", safe("REPAIR_SERVICE_IDENTITY", "Repair service identity", "Recreate the system user/group and service directories (217/USER, 226/NAMESPACE).")],
  ["REPAIR_WORKING_DIRECTORY", safe("REPAIR_WORKING_DIRECTORY", "Repair working directory", "Repair WorkingDirectory traversal, ownership and pointer (200/CHDIR).")],
  ["REPAIR_LAUNCHER", safe("REPAIR_LAUNCHER", "Repair launcher", "Make the generated launcher executable and strip CRLF (203/EXEC, exec format).")],
  ["RESET_FAILED_SERVICE", safe("RESET_FAILED_SERVICE", "Reset failed service", "Reload unit definitions and clear failed/start-limit state.")],
  ["REINSTALL_SERVICE_UNIT", safe("REINSTALL_SERVICE_UNIT", "Reinstall service unit", "Reinstall the generated systemd unit artifact from the release (unit not found).")],
  ["REINSTALL_PYTHON_DEPENDENCIES", safe("REINSTALL_PYTHON_DEPENDENCIES", "Reinstall Python dependencies", "Reinstall declared Python dependencies into the release venv (No module named).")],
  ["REINSTALL_NODE_DEPENDENCIES", safe("REINSTALL_NODE_DEPENDENCIES", "Reinstall Node dependencies", "Reinstall declared Node dependencies from the lockfile (Cannot find module).")],
  ["REPAIR_CADDY_CONFIG", safe("REPAIR_CADDY_CONFIG", "Repair Caddy config", "Format, validate and reload the generated Caddyfile.")],
  ["REPAIR_ENV_FILE", safe("REPAIR_ENV_FILE", "Repair env file", "Recreate the runtime environment file with mode 600.")],
  ["REPAIR_DNS", safe("REPAIR_DNS", "Repair DNS", "Configure DNS resolvers when none are configured.")],
  ["OPEN_FIREWALL_PORT", safe("OPEN_FIREWALL_PORT", "Open firewall port", "Open the published port in the active ufw/firewalld firewall.")],
  ["REPAIR_STATIC_ROOT", safe("REPAIR_STATIC_ROOT", "Repair static serving root", "Point generated serving config at real build output (dist/build/out/public) with SPA fallback and restart.")],
  ["NORMALIZE_UNIT_PLACEHOLDERS", safe("NORMALIZE_UNIT_PLACEHOLDERS", "Normalize unit placeholders", "Rewrite unexpanded $PORT/$HOST in the installed unit and generated launcher to ${PORT}/${HOST}, pin Environment=PORT, daemon-reload and restart the owned service.")]
]);

export const APPROVED_REMEDIATION_IDS = [...REMEDIATION_REGISTRY.keys()];
export function getRemediation(id: string) { return REMEDIATION_REGISTRY.get(id); }

function planServiceName(request: DoctorRequestLike): string | undefined {
  if (request.serviceName) return request.serviceName;
  const plan = request.plan as { resources?: { service_name?: unknown } } | undefined;
  const name = plan?.resources?.service_name;
  return typeof name === "string" && name ? name : undefined;
}

export async function executeRegisteredRemediation(
  id: string, r: DoctorRequestLike, e: DoctorExecutor,
  owner: "LAUNCHFORGE" | "INFRA" | "USER" = "INFRA", approved = true,
  classification: FailureClassification = "UNKNOWN",
): Promise<{ precondition: ValidationResult; operation: OperationResult; postcondition: ValidationResult; freshEvidence?: EvidenceBundle }> {
  const remediation = getRemediation(id);
  if (!remediation) throw new Error(`Unregistered remediationId: ${id}`);
  const auth = authorizeAction(
    { action: remediation.action, classification,
      resource: { deploymentJobId: r.deploymentJobId, serverId: r.serverId, serviceName: planServiceName(r) },
      risk: remediation.risk, requiresApproval: remediation.requiresApproval },
    r, owner, approved);
  if (!auth.allowed) {
    return { precondition: { passed: false, summary: auth.reason },
             operation: { succeeded: false, summary: auth.reason },
             postcondition: { passed: false, summary: auth.reason } };
  }
  let freshEvidence: EvidenceBundle | undefined;
  try { freshEvidence = await e.collectEvidence(r); } catch { /* evidence is best-effort */ }
  const pre = await remediation.precondition(r, e);
  if (!pre.passed) {
    return { precondition: pre, operation: { succeeded: false, summary: pre.summary },
             postcondition: pre, freshEvidence };
  }
  let operation: OperationResult;
  try { operation = await remediation.apply(r, e); }
  catch (err) { operation = { succeeded: false, summary: err instanceof Error ? err.message : String(err) }; }
  let post: ValidationResult = { passed: false, summary: operation.summary || "Remediation did not succeed." };
  if (operation.succeeded) {
    try { post = await remediation.postcondition(r, e); }
    catch (err) { post = { passed: false, summary: err instanceof Error ? err.message : String(err) }; }
  }
  return { precondition: pre, operation, postcondition: post, freshEvidence };
}
