import test from "node:test";
import assert from "node:assert/strict";
import { buildDeploymentContext, failureSignature, redactSecrets } from "../src/context/builder.js";
import { BudgetGuard } from "../src/budget/guard.js";
import { auditDeployment } from "../src/audit/pre-deployment.js";
import { lookupKnownFailure } from "../src/knowledge-base/index.js";
import { validateDiagnosis } from "../src/diagnosis/schema.js";
import { classifyOwnership } from "../src/ownership/classifier.js";
import { evaluatePolicy } from "../src/policy/gate.js";
import { DoctorService } from "../src/doctor/service.js";
import { executeRegisteredRemediation } from "../src/remediation/registry.js";
import type { DoctorExecutor } from "../src/types.js";
import { authorizeAction } from "../src/policy/actions.js";
import { RUNBOOKS, lookupRunbook } from "../src/knowledge-base/runbooks.js";

const cleanPlan = { valid: true, detection: { runtime: "python", package_manager: "pip", start_cmd: "gunicorn app:app" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/launchforge/app", release_directory: "/opt/launchforge/app/releases/1" }, artifacts: [], errors: [] };

test("context is bounded and redacts secrets", () => {
  const context = buildDeploymentContext({
    deploymentJobId: "job-123", startCommand: "TOKEN=super-secret gunicorn app:app", generatedServiceUnit: "x".repeat(100_000),
    relevantLogs: Array.from({ length: 500 }, () => "Authorization: Bearer verylongsecretvalue"), transferManifest: Array.from({ length: 500 }, (_, i) => `file-${i}`)
  }, { maxChars: 8_000, maxListItems: 10, maxItemChars: 100 });
  assert.ok(JSON.stringify(context).length <= 8_000);
  assert.doesNotMatch(JSON.stringify(context), /verylongsecretvalue|super-secret/);
  assert.deepEqual(redactSecrets({ apiKey: "anything", nested: [{ token: "value" }] }), { apiKey: "[REDACTED]", nested: [{ token: "[REDACTED]" }] });
});

test("budget guard enforces AI, remediation, signature, and evidence limits", () => {
  const guard = new BudgetGuard({ maxAiCalls: 1, maxAiTokens: 100, maxRemediationAttempts: 1, maxAttemptsPerSignature: 1, maxEvidenceLoops: 1 });
  assert.ok(guard.canCallAi(100)); guard.recordAiCall(100); assert.equal(guard.canCallAi(1), false);
  assert.ok(guard.canRemediate("sig")); guard.recordRemediation("sig"); assert.equal(guard.canRemediate("sig"), false);
  assert.ok(guard.canCollectEvidence()); guard.recordEvidenceLoop(); assert.equal(guard.canCollectEvidence(), false);
});

test("audit returns clean and failed structured results", () => {
  assert.equal(auditDeployment({ plan: cleanPlan }).clean, true);
  const failed = auditDeployment({ plan: { ...cleanPlan, valid: false, errors: ["invalid generated artifact"] } });
  assert.equal(failed.clean, false);
  assert.equal(failed.findings[0].type, "INVALID_PLAN");
});

test("audit blocks a requested and planned strategy mismatch", () => {
  const result = auditDeployment({ strategy: "DOCKER", plan: cleanPlan });
  assert.equal(result.clean, false);
  assert.equal(result.findings[0]?.type, "STRATEGY_MISMATCH");
});

test("knowledge base recognizes known and unknown signatures", () => {
  assert.equal(lookupKnownFailure("systemd failed to load unit")?.remediationId, "REINSTALL_SERVICE_UNIT");
  assert.equal(lookupKnownFailure("quantum widget returned an opaque failure"), undefined);
});

test("AI response schema rejects malformed or command-like responses", () => {
  assert.throws(() => validateDiagnosis({ owner: "INFRA" }), /missing rootCause/);
  assert.throws(() => validateDiagnosis({ rootCause: "use systemctl restart", classification: "SYSTEMD", owner: "INFRA", confidence: .9, failureSignature: "x", action: "STOP", remediationId: "", reason: "reason", evidence: [] }), /command-like/);
  assert.equal(validateDiagnosis({ rootCause: "runtime mismatch", classification: "RUNTIME", owner: "INFRA", confidence: .8, failureSignature: "x", action: "COLLECT_EVIDENCE", remediationId: "VERIFY_RUNTIME_VERSION", reason: "version evidence is needed", evidence: ["runtime report"] }).owner, "INFRA");
});

test("ownership and policy gate stop USER-owned problems", () => {
  const ownership = classifyOwnership([{ type: "ENV", severity: "HIGH", component: "env", evidence: ["missing value"], ownerHint: "USER" }], "missing environment variable");
  assert.equal(ownership.owner, "USER");
  const diagnosis = { rootCause: "application configuration", classification: "USER_CONFIG" as const, owner: "USER" as const, confidence: .95, failureSignature: "sig", action: "AUTO_REMEDIATE" as const, remediationId: "x", reason: "configuration", evidence: [] };
  const decision = evaluatePolicy(diagnosis, ownership, new BudgetGuard());
  assert.equal(decision.decision, "STOP_ESCALATE");
  assert.equal(decision.allowed, false);
});

test("clean doctor result preserves deployment-job correlation", async () => {
  const result = await new DoctorService().run({ deploymentJobId: "deployment-job-42", plan: cleanPlan, detectedStack: cleanPlan.detection, startCommand: "gunicorn app:app", workingDirectory: "/opt/launchforge/app/releases/1", transferManifest: ["app.py"] });
  assert.equal(result.deploymentJobId, "deployment-job-42");
  assert.equal(result.policy?.decision, "CONTINUE_EXISTING_DEPLOYMENT");
});

class FakeExecutor implements DoctorExecutor {
  applyResult = { succeeded: true, summary: "safe operation" };
  canaryResult = { passed: true, summary: "single-instance compatibility canary passed" };
  healthResult = { passed: true, summary: "all health checks passed" };
  calls: string[] = [];
  async preValidate() { this.calls.push("pre"); return { passed: true, summary: "preconditions passed" }; }
  async collectEvidence() { this.calls.push("evidence"); return { failedCommandReference: "VERIFY_HEALTH", stdoutTail: "bounded", bounded: true }; }
  async applyRemediation() { this.calls.push("apply"); return this.applyResult; }
  async postValidate() { this.calls.push("post"); return { passed: true, summary: "postconditions passed" }; }
  async resumeDeployment() { this.calls.push("resume"); return { succeeded: true, deploymentRunId: "run-1", summary: "deployment finished" }; }
  async canaryCheck() { this.calls.push("canary"); return this.canaryResult; }
  async promote() { this.calls.push("promote"); return { succeeded: true, summary: "promoted" }; }
  async restart() { this.calls.push("restart"); return { succeeded: true, summary: "restarted" }; }
  async healthCheck() { this.calls.push("health"); return this.healthResult; }
  async rollback() { this.calls.push("rollback"); return { succeeded: true, summary: "rolled back" }; }
}

test("approved clean flow resumes the existing executor and verifies it", async () => {
  const executor = new FakeExecutor();
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-success", approved: true, plan: cleanPlan, transferManifest: ["app.py"],
  });
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.report?.outcome, "SUCCESS");
  assert.deepEqual(executor.calls, ["pre", "resume", "canary", "promote", "health"]);
  assert.ok(result.auditTrail?.some((event) => event.type === "doctor.completed"));
});

test("registered remediation enforces preconditions and postconditions", async () => {
  const executor = new FakeExecutor();
  const outcome = await executeRegisteredRemediation("VERIFY_RUNTIME_VERSION", { deploymentJobId: "job-remediate" }, executor);
  assert.equal(outcome.precondition.passed, true);
  assert.equal(outcome.operation.succeeded, true);
  assert.equal(outcome.postcondition.passed, true);
  assert.deepEqual(executor.calls, ["evidence", "pre", "apply", "post"]);
});

test("failed registered remediation escalates without starting deployment", async () => {
  const executor = new FakeExecutor();
  executor.applyResult = { succeeded: false, summary: "controlled operation failed" };
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-remediation-failure", approved: true, plan: { ...cleanPlan, valid: false, errors: ["systemd failed to load unit"] },
  });
  assert.equal(result.outcome, "ESCALATED");
  assert.equal(executor.calls.includes("resume"), false);
  assert.ok(result.report?.nextAction, "report must have a nextAction");
});

test("user-owned failure produces actionable user escalation", async () => {
  const result = await new DoctorService().run({
    deploymentJobId: "job-user", approved: true, plan: cleanPlan, currentFailure: "missing required environment variable DATABASE_URL",
  });
  assert.equal(result.outcome, "USER_ACTION_REQUIRED");
  assert.match(result.report?.nextAction ?? "", /Set the named variable|Environment/i);
});

test("typed action authorization rejects arbitrary commands and foreign resources", () => {
  const request = { deploymentJobId: "job-actions", serverId: "server-a" };
  assert.equal(authorizeAction({ action: "rm -rf /", classification: "FILESYSTEM", resource: request, risk: "HIGH", requiresApproval: true }, request, "INFRA", true).allowed, false);
  assert.equal(authorizeAction({ action: "restart_service", classification: "SYSTEMD", resource: { ...request, serverId: "server-b", serviceName: "other" }, risk: "HIGH", requiresApproval: true }, request, "INFRA", true).allowed, false);
  assert.equal(authorizeAction({ action: "restart_service", classification: "SYSTEMD", resource: { ...request, serviceName: "launchforge-app" }, risk: "HIGH", requiresApproval: true }, request, "INFRA", false).allowed, false);
});

test("user code and configuration classifications cannot pass policy", () => {
  const ownership = { owner: "INFRA" as const, confidence: 0.99, reason: "test", evidence: [] };
  const diagnosis = { rootCause: "application exception", classification: "USER_CODE" as const, owner: "INFRA" as const, confidence: .99, failureSignature: "sig-user-code", action: "AUTO_REMEDIATE" as const, remediationId: "VERIFY_RUNTIME_VERSION", reason: "test", evidence: [] };
  assert.equal(evaluatePolicy(diagnosis, ownership, new BudgetGuard()).decision, "STOP_ESCALATE");
});

test("reference runbooks are machine-readable and fast-path known failures", () => {
  assert.ok(RUNBOOKS.length >= 16);
  for (const runbook of RUNBOOKS) {
    assert.ok(runbook.id && runbook.requiredEvidence.length && runbook.verificationChecks.length);
    assert.equal(runbook.maximumAttempts, 1);
  }
  assert.equal(lookupRunbook("nginx upstream connection refused")?.classification, "REVERSE_PROXY_FAILURE");
  assert.equal(lookupKnownFailure("address already in use")?.classification, "PORT_CONFLICT");
});

test("recovery collects concrete evidence before diagnosing an opaque exit code", async () => {
  const executor = new FakeExecutor();
  const failure = {
    kind: "deployment_step_failure",
    failureContext: {
      failedStepId: "PROVISION_RESOURCES",
      failedCommand: "groupadd --system launchforge-app",
      exitCode: 6,
      stdout: "",
      stderr: "groupadd: failure",
      executionError: "Step exited with code 6. Documented rollback: Release the reserved port.",
    },
  };
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-opaque-provision", approved: true, plan: cleanPlan, currentFailure: failure,
  });
  assert.equal(result.outcome, "ESCALATED");
  // Deterministic mode: an unknown signature gets a deterministic UNKNOWN
  // diagnosis with the evidence report - never "verify the Kimi key".
  assert.equal(result.diagnosis?.classification, "UNKNOWN");
  assert.equal(result.mode?.mode, "deterministic");
  assert.ok(result.evidence!.length >= 1, "must collect at least initial evidence");
  assert.ok(executor.calls.includes("evidence"), "executor must collect evidence");
  assert.doesNotMatch(result.error ?? "", /Kimi/i);
  assert.doesNotMatch(result.report?.nextAction ?? "", /Kimi API endpoint and key/i);
  assert.match(result.report?.nextAction ?? "", /AI Doctor collected the evidence/i);
  assert.equal(lookupKnownFailure(failure), undefined);
  assert.equal(failureSignature(failure), failureSignature({ ...failure, failureContext: { ...failure.failureContext, executionError: "Step exited with code 6. Documented rollback: Remove the created network." } }));
});

test("broader server failures select bounded runbooks without selecting commands", () => {
  assert.equal(lookupKnownFailure("permission denied writing the release")?.classification, "PERMISSION");
  assert.equal(lookupKnownFailure("permission denied writing the release")?.remediationId, "REPAIR_PERMISSIONS");
  assert.equal(lookupKnownFailure("temporary failure in name resolution")?.classification, "DNS");
  assert.equal(lookupKnownFailure("docker container unhealthy")?.classification, "DOCKER");
  assert.equal(lookupRunbook("nginx upstream connection refused")?.classification, "REVERSE_PROXY_FAILURE");
  assert.equal(lookupRunbook("TLS certificate expired")?.classification, "TLS");
});

test("static LaunchForge artifact findings outrank an infrastructure suggestion", () => {
  const result = classifyOwnership([
    { type: "INVALID_DEPLOYMENT_ARTIFACT", severity: "HIGH", component: "SYSTEMD_SERVICE", evidence: ["empty ExecStart"], ownerHint: "LAUNCHFORGE" },
  ], "permission denied", "INFRA");
  assert.equal(result.owner, "LAUNCHFORGE");
});

test("port conflict is a user action and never kills the unknown process", async () => {
  const executor = new FakeExecutor();
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-port-evidence", approved: true, plan: cleanPlan, currentFailure: "address already in use",
  });
  assert.equal(result.outcome, "USER_ACTION_REQUIRED");
  assert.equal(result.remediationId, "COLLECT_PORT_HEALTH_EVIDENCE");
  assert.equal(executor.calls.includes("resume"), false);
  assert.match(result.report?.nextAction ?? "", /Stop the process|re-plan/i);
});

test("service startup failure is fixed deterministically without any LLM key", async () => {
  const executor = new FakeExecutor();
  const plan = { ...cleanPlan, resources: { ...cleanPlan.resources, service_name: "launchforge-app" } };
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-owned-restart", approved: true, plan, currentFailure: "systemd failed to start service",
  });
  // No Kimi/Groq key in the test env: deterministic mode must still fix a
  // known signature and complete, never escalate for the missing LLM.
  assert.equal(result.mode?.mode, "deterministic");
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.remediationId, "RESTART_OWNED_SERVICE");
  assert.ok(executor.calls.includes("restart"), "must restart only the plan-owned service");
  assert.ok(executor.calls.includes("resume"), "must resume after the fix verifies");
});
