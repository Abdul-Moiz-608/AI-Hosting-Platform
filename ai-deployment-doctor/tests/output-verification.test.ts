import test from "node:test";
import assert from "node:assert/strict";
import { buildDeploymentContext, failureSignature, redactSecrets } from "../src/context/builder.js";
import { BudgetGuard, budgetConfigFromEnv } from "../src/budget/guard.js";
import { auditDeployment } from "../src/audit/pre-deployment.js";
import { lookupKnownFailure } from "../src/knowledge-base/index.js";
import { validateDiagnosis } from "../src/diagnosis/schema.js";
import { classifyOwnership } from "../src/ownership/classifier.js";
import { evaluatePolicy, APPROVED_REMEDIATIONS } from "../src/policy/gate.js";
import { DoctorService } from "../src/doctor/service.js";
import { executeRegisteredRemediation, getRemediation, REMEDIATION_REGISTRY, APPROVED_REMEDIATION_IDS } from "../src/remediation/registry.js";
import { authorizeAction, ALLOWED_ACTIONS } from "../src/policy/actions.js";
import { RUNBOOKS, lookupRunbook } from "../src/knowledge-base/runbooks.js";
import { KnowledgeBase } from "../src/knowledge-base/learning.js";
import { AuditTrail } from "../src/audit/trail.js";
import { createExplainabilityReport } from "../src/doctor/report.js";
import type { DoctorExecutor, DoctorRequestLike } from "../src/types.js";

const cleanPlan = {
  valid: true,
  detection: { runtime: "python", package_manager: "pip", start_cmd: "gunicorn app:app" },
  strategy: { strategy: "NATIVE" },
  resources: { deployment_path: "/opt/launchforge/app", release_directory: "/opt/launchforge/app/releases/1", service_name: "launchforge-app" },
  artifacts: [],
  errors: [],
};

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Context Builder
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: context builder produces bounded, secret-free JSON", () => {
  const context = buildDeploymentContext({
    deploymentJobId: "job-output-1",
    startCommand: "gunicorn app:app",
    generatedServiceUnit: "[Service]\nExecStart=/usr/bin/gunicorn\nEnvironment=API_KEY=sk_live_abc123def456",
    relevantLogs: ["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature"],
    transferManifest: ["app.py", "requirements.txt", ".env"],
  });

  const json = JSON.stringify(context);
  // API key starting with sk_ must be redacted by SECRET_PATTERNS
  assert.doesNotMatch(json, /sk_live_abc123def456/, "API key must be redacted");
  // Bearer token must be redacted
  assert.doesNotMatch(json, /eyJhbGciOiJIUzI1NiJ9/, "bearer token must be redacted");
  // API_KEY env var must be redacted because key name matches SECRET_KEY
  assert.doesNotMatch(json, /API_KEY=sk_live/, "API_KEY env var must be redacted");
  // Must contain safe fields
  assert.match(json, /deploymentJobId/, "deploymentJobId must be present");
  assert.match(json, /job-output-1/, "deploymentJobId value must be preserved");
  assert.ok(context._bounded === false || (context as any)._contextChars > 0, "context must report bounding stats");
});

test("OUTPUT: failureSignature is deterministic and stable", () => {
  const failureA = { failedStepTitle: "Install dependencies", stderr: "npm ERR! code ERESOLVE" };
  const failureB = { failedStepTitle: "Install dependencies", stderr: "npm ERR! code ERESOLVE" };
  const sigA = failureSignature(failureA);
  const sigB = failureSignature(failureB);
  assert.equal(sigA, sigB, "identical failures produce identical signatures");
  assert.ok(typeof sigA === "string" && sigA.length === 24, "signature is a 24-char hex string");
  // Different failure produces different signature
  const sigC = failureSignature({ failedStepTitle: "Different error", stderr: "something else" });
  assert.notEqual(sigA, sigC, "different failures produce different signatures");
});

test("OUTPUT: redactSecrets strips nested secrets from arbitrary objects", () => {
  const input = {
    config: { password: "hunter2", api_key: "sk-1234567890abcdef" },
    logs: ["Authorization: Bearer abcdef1234567890abcdef"],
    metadata: { public: "safe-value", private_key: "-----BEGIN RSA PRIVATE KEY-----\nMIIE..." },
  };
  const redacted = redactSecrets(input) as Record<string, unknown>;
  const json = JSON.stringify(redacted);
  assert.doesNotMatch(json, /hunter2/, "password must be redacted");
  assert.doesNotMatch(json, /sk-1234567890abcdef/, "api_key must be redacted");
  assert.doesNotMatch(json, /abc1234567890/, "bearer token must be redacted");
  assert.doesNotMatch(json, /BEGIN RSA PRIVATE KEY/, "private key must be redacted");
  assert.match(json, /safe-value/, "non-secret value must be preserved");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Budget Guard
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: budget guard returns correct boolean outputs for each gate", () => {
  const guard = new BudgetGuard({
    maxAiCalls: 2, maxAiTokens: 200, maxRemediationAttempts: 3,
    maxAttemptsPerSignature: 1, maxEvidenceLoops: 2,
  });
  // AI gate
  assert.equal(guard.canCallAi(50), true, "should allow first AI call");
  guard.recordAiCall(50);
  assert.equal(guard.usage.aiCalls, 1, "aiCalls counter must increment");
  assert.equal(guard.usage.aiTokens, 50, "aiTokens counter must track tokens");
  assert.equal(guard.canCallAi(150), true, "should allow second AI call within budget");
  guard.recordAiCall(150);
  assert.equal(guard.canCallAi(1), false, "should block third AI call (exceeds maxAiCalls)");
  // Remediation gate per signature
  assert.equal(guard.canRemediate("sig-a"), true, "should allow first remediation for sig-a");
  guard.recordRemediation("sig-a");
  assert.equal(guard.canRemediate("sig-a"), false, "should block second remediation for sig-a (maxAttemptsPerSignature=1)");
  assert.equal(guard.canRemediate("sig-b"), true, "should allow remediation for different signature sig-b");
  // Evidence gate
  assert.equal(guard.canCollectEvidence(), true, "should allow first evidence loop");
  guard.recordEvidenceLoop();
  assert.equal(guard.canCollectEvidence(), true, "should allow second evidence loop");
  guard.recordEvidenceLoop();
  assert.equal(guard.canCollectEvidence(), false, "should block third evidence loop (maxEvidenceLoops=2)");
});

test("OUTPUT: budgetConfigFromEnv reads environment or falls back to defaults", () => {
  const defaults = budgetConfigFromEnv({});
  assert.equal(defaults.maxAiCalls, 4, "default maxAiCalls is 4");
  assert.equal(defaults.maxAiTokens, 4000, "default maxAiTokens is 4000");
  assert.equal(defaults.maxRemediationAttempts, 5, "default maxRemediationAttempts is 5");
  assert.equal(defaults.maxAttemptsPerSignature, 2, "default maxAttemptsPerSignature is 2");
  assert.equal(defaults.maxEvidenceLoops, 6, "default maxEvidenceLoops is 6");

  const custom = budgetConfigFromEnv({
    MAX_AI_CALLS: "5",
    MAX_AI_TOKENS: "10000",
    MAX_REMEDIATION_ATTEMPTS: "10",
    MAX_ATTEMPTS_PER_SIGNATURE: "3",
    MAX_EVIDENCE_LOOPS: "7",
  });
  assert.equal(custom.maxAiCalls, 5);
  assert.equal(custom.maxAiTokens, 10000);
  assert.equal(custom.maxRemediationAttempts, 10);
  assert.equal(custom.maxAttemptsPerSignature, 3);
  assert.equal(custom.maxEvidenceLoops, 7);
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Audit Pre-Deployment
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: auditDeployment returns clean for valid plan, findings for invalid", () => {
  const clean = auditDeployment({ plan: cleanPlan });
  assert.equal(clean.clean, true, "valid plan must be clean");
  assert.ok(Array.isArray(clean.findings), "findings must be an array");
  assert.equal(clean.findings.length, 0, "clean plan must have zero findings");

  const invalid = auditDeployment({ plan: { ...cleanPlan, valid: false, errors: ["unit file malformed"] } });
  assert.equal(invalid.clean, false, "invalid plan must not be clean");
  assert.ok(invalid.findings.length > 0, "invalid plan must have findings");
  assert.equal(invalid.findings[0].type, "INVALID_PLAN", "first finding must be INVALID_PLAN");
  assert.equal(invalid.findings[0].severity, "HIGH", "INVALID_PLAN must be HIGH severity");
  assert.equal(invalid.findings[0].ownerHint, "LAUNCHFORGE", "INVALID_PLAN must be LAUNCHFORGE-owned");
});

test("OUTPUT: auditDeployment detects strategy mismatch with correct finding", () => {
  const result = auditDeployment({ strategy: "DOCKER", plan: cleanPlan });
  assert.equal(result.clean, false);
  const finding = result.findings.find(f => f.type === "STRATEGY_MISMATCH");
  assert.ok(finding, "must have STRATEGY_MISMATCH finding");
  assert.match(finding.evidence[0], /DOCKER/, "must mention requested strategy");
  assert.match(finding.evidence[0], /NATIVE/, "must mention planned strategy");
  assert.equal(finding.ownerHint, "LAUNCHFORGE");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Knowledge Base Lookup
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: lookupKnownFailure returns structured KnownIssue for each failure type", () => {
  const testCases = [
    { input: "node: command not found", expectedCategory: "missing system tool", expectedRemediation: "INSTALL_SYSTEM_TOOL" },
    { input: "pip install failed dependency resolution for pandas", expectedCategory: "missing package manager", expectedRemediation: "VERIFY_PACKAGE_MANAGER" },
    { input: "systemd failed to load unit", expectedCategory: "systemd unit not found", expectedRemediation: "REINSTALL_SERVICE_UNIT" },
    { input: "ExecStart is empty", expectedCategory: "invalid ExecStart", expectedRemediation: "REVIEW_EXEC_START" },
    { input: "working directory /opt/app does not exist", expectedCategory: "wrong working directory", expectedRemediation: "REVIEW_WORKING_DIRECTORY" },
    { input: "permission denied accessing release", expectedCategory: "permission denied", expectedRemediation: "REPAIR_PERMISSIONS" },
    { input: "address already in use port 3000", expectedCategory: "port conflict", expectedRemediation: "COLLECT_PORT_HEALTH_EVIDENCE" },
    { input: "missing required environment variable DATABASE_URL", expectedCategory: "environment configuration issue", expectedRemediation: "REVIEW_ENVIRONMENT_PRESENCE" },
  ];

  for (const tc of testCases) {
    const result = lookupKnownFailure(tc.input);
    assert.ok(result, `must find known failure for: ${tc.input}`);
    assert.equal(result!.category, tc.expectedCategory, `category must match for: ${tc.input}`);
    assert.equal(result!.remediationId, tc.expectedRemediation, `remediationId must match for: ${tc.input}`);
    assert.ok(typeof result!.signature === "string" && result!.signature.length === 24, "signature must be valid");
    assert.ok(typeof result!.reason === "string" && result!.reason.length > 0, "reason must be non-empty");
  }
});

test("OUTPUT: lookupKnownFailure returns undefined for unrecognized failures", () => {
  assert.equal(lookupKnownFailure("quantum entanglement failed"), undefined);
  assert.equal(lookupKnownFailure(""), undefined);
  assert.equal(lookupKnownFailure(null), undefined);
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Runbooks
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: runbooks are machine-readable with correct structure", () => {
  assert.ok(RUNBOOKS.length >= 16, `must have at least 16 runbooks, got ${RUNBOOKS.length}`);
  for (const rb of RUNBOOKS) {
    assert.ok(typeof rb.id === "string" && rb.id.length > 0, `runbook ${rb.id} must have non-empty id`);
    assert.ok(rb.detection instanceof RegExp, `runbook ${rb.id} must have a RegExp detection`);
    assert.ok(Array.isArray(rb.safeActions) && rb.safeActions.length > 0, `runbook ${rb.id} must have safeActions`);
    assert.ok(Array.isArray(rb.requiredEvidence) && rb.requiredEvidence.length > 0, `runbook ${rb.id} must have requiredEvidence`);
    assert.ok(Array.isArray(rb.verificationChecks) && rb.verificationChecks.length > 0, `runbook ${rb.id} must have verificationChecks`);
    assert.equal(rb.maximumAttempts, 1, `runbook ${rb.id} must have maximumAttempts=1`);
  }
});

test("OUTPUT: lookupRunbook matches failure text to correct runbook", () => {
  assert.equal(lookupRunbook("nginx upstream connection refused")?.classification, "REVERSE_PROXY_FAILURE");
  assert.equal(lookupRunbook("docker container unhealthy")?.classification, "DOCKER");
  assert.equal(lookupRunbook("TLS certificate expired")?.classification, "TLS");
  assert.equal(lookupRunbook("temporary failure in name resolution")?.classification, "DNS");
  assert.equal(lookupRunbook("uvicorn not found in PATH")?.classification, "UVICORN");
  assert.equal(lookupRunbook("gunicorn workers not responding")?.classification, "GUNICORN");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: AI Diagnosis Schema Validation
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: validateDiagnosis returns typed DiagnosisResult for valid input", () => {
  const valid = {
    rootCause: "runtime version mismatch",
    classification: "RUNTIME",
    owner: "INFRA",
    confidence: 0.85,
    failureSignature: "abc123def456",
    action: "AUTO_REMEDIATE",
    remediationId: "VERIFY_RUNTIME_VERSION",
    reason: "Node.js 16 found, project requires Node.js 20",
    evidence: ["runtime check showed node v16.20.2"],
  };
  const result = validateDiagnosis(valid);
  assert.equal(result.classification, "RUNTIME");
  assert.equal(result.owner, "INFRA");
  assert.equal(result.action, "AUTO_REMEDIATE");
  assert.equal(result.remediationId, "VERIFY_RUNTIME_VERSION");
  assert.equal(result.evidence.length, 1);
});

test("OUTPUT: validateDiagnosis rejects missing fields with specific error", () => {
  assert.throws(() => validateDiagnosis({}), /missing rootCause/);
  assert.throws(() => validateDiagnosis({ rootCause: "x" }), /missing classification/);
  assert.throws(() => validateDiagnosis({ rootCause: "x", classification: "RUNTIME" }), /missing owner/);
});

test("OUTPUT: validateDiagnosis rejects command-like text in any field", () => {
  const withCommand = {
    rootCause: "sudo systemctl restart nginx",
    classification: "SYSTEMD", owner: "INFRA", confidence: 0.9,
    failureSignature: "x", action: "STOP", remediationId: "", reason: "fix", evidence: [],
  };
  assert.throws(() => validateDiagnosis(withCommand), /command-like/);
});

test("OUTPUT: validateDiagnosis rejects invalid classification values", () => {
  assert.throws(() => validateDiagnosis({
    rootCause: "test", classification: "INVALID", owner: "INFRA", confidence: 0.9,
    failureSignature: "x", action: "STOP", remediationId: "", reason: "test", evidence: [],
  }), /does not match/);
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Ownership Classifier
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: classifyOwnership returns correct owner based on findings hierarchy", () => {
  // USER findings take priority
  const userOwnership = classifyOwnership(
    [{ type: "ENV", severity: "HIGH", component: "env", evidence: ["missing DATABASE_URL"], ownerHint: "USER" }],
    "missing env"
  );
  assert.equal(userOwnership.owner, "USER");
  assert.equal(userOwnership.confidence, 0.9);
  assert.match(userOwnership.reason, /application-owned/);

  // LAUNCHFORGE outranks INFRA
  const launchforgeOwnership = classifyOwnership(
    [
      { type: "ARTIFACT", severity: "HIGH", component: "unit", evidence: ["bad exec"], ownerHint: "LAUNCHFORGE" },
      { type: "SERVER", severity: "HIGH", component: "runtime", evidence: ["old version"], ownerHint: "INFRA" },
    ],
    "server issue", "INFRA"
  );
  assert.equal(launchforgeOwnership.owner, "LAUNCHFORGE");
  assert.match(launchforgeOwnership.reason, /generated deployment metadata/);

  // Falls back to suggested owner
  const suggestedOwnership = classifyOwnership([], "some failure", "INFRA");
  assert.equal(suggestedOwnership.owner, "INFRA");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Policy Gate
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: evaluatePolicy returns STOP_ESCALATE for USER-owned failures", () => {
  const ownership = { owner: "USER" as const, confidence: 0.95, reason: "test", evidence: [] };
  const diagnosis = {
    rootCause: "config", classification: "USER_CONFIG" as const, owner: "USER" as const,
    confidence: 0.95, failureSignature: "sig", action: "AUTO_REMEDIATE" as const,
    remediationId: "x", reason: "test", evidence: [],
  };
  const decision = evaluatePolicy(diagnosis, ownership, new BudgetGuard());
  assert.equal(decision.decision, "STOP_ESCALATE");
  assert.equal(decision.allowed, false);
  assert.match(decision.reason, /User/i);
});

test("OUTPUT: evaluatePolicy returns STOP_ESCALATE for low confidence", () => {
  const ownership = { owner: "INFRA" as const, confidence: 0.5, reason: "test", evidence: [] };
  const diagnosis = {
    rootCause: "runtime", classification: "RUNTIME" as const, owner: "INFRA" as const,
    confidence: 0.5, failureSignature: "sig", action: "AUTO_REMEDIATE" as const,
    remediationId: "VERIFY_RUNTIME_VERSION", reason: "test", evidence: [],
  };
  const decision = evaluatePolicy(diagnosis, ownership, new BudgetGuard());
  assert.equal(decision.decision, "STOP_ESCALATE");
  assert.equal(decision.allowed, false);
});

test("OUTPUT: evaluatePolicy returns AUTO_REMEDIATE_CANDIDATE for valid diagnosis", () => {
  const ownership = { owner: "INFRA" as const, confidence: 0.95, reason: "test", evidence: [] };
  const diagnosis = {
    rootCause: "runtime version mismatch", classification: "RUNTIME" as const, owner: "INFRA" as const,
    confidence: 0.95, failureSignature: "sig-valid", action: "AUTO_REMEDIATE" as const,
    remediationId: "VERIFY_RUNTIME_VERSION", reason: "Node 16 found, need 20", evidence: [],
  };
  const decision = evaluatePolicy(diagnosis, ownership, new BudgetGuard());
  assert.equal(decision.decision, "AUTO_REMEDIATE_CANDIDATE");
  assert.equal(decision.allowed, true);
});

test("OUTPUT: evaluatePolicy returns COLLECT_MORE_EVIDENCE without diagnosis", () => {
  const decision = evaluatePolicy(undefined, undefined, new BudgetGuard());
  assert.equal(decision.decision, "COLLECT_MORE_EVIDENCE");
  assert.equal(decision.allowed, false);
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Action Authorization
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: authorizeAction allows valid typed action", () => {
  const request: DoctorRequestLike = { deploymentJobId: "job-1", serverId: "srv-1" };
  const result = authorizeAction({
    action: "restart_service", classification: "SYSTEMD",
    resource: { deploymentJobId: "job-1", serverId: "srv-1", serviceName: "launchforge-app" },
    risk: "MEDIUM", requiresApproval: true,
  }, request, "INFRA", true);
  assert.equal(result.allowed, true);
  assert.match(result.reason, /passed/);
});

test("OUTPUT: authorizeAction rejects arbitrary shell commands", () => {
  const request: DoctorRequestLike = { deploymentJobId: "job-1", serverId: "srv-1" };
  const result = authorizeAction({
    action: "rm -rf /", classification: "FILESYSTEM",
    resource: { deploymentJobId: "job-1", serverId: "srv-1" },
    risk: "HIGH", requiresApproval: true,
  }, request, "INFRA", true);
  assert.equal(result.allowed, false);
  assert.match(result.reason, /not allowlisted/);
});

test("OUTPUT: authorizeAction rejects foreign resource IDs", () => {
  const request: DoctorRequestLike = { deploymentJobId: "job-1", serverId: "srv-1" };
  const result = authorizeAction({
    action: "restart_service", classification: "SYSTEMD",
    resource: { deploymentJobId: "job-999", serverId: "srv-999", serviceName: "other" },
    risk: "HIGH", requiresApproval: true,
  }, request, "INFRA", true);
  assert.equal(result.allowed, false);
  assert.match(result.reason, /not owned/);
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Remediation Registry
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: all remediation IDs are registered and structurally valid", () => {
  assert.equal(REMEDIATION_REGISTRY.size, 44, "must have exactly 44 registered remediations");
  for (const [id, def] of REMEDIATION_REGISTRY) {
    assert.equal(def.id, id, `remediation ${id} id must match key`);
    assert.ok(typeof def.title === "string" && def.title.length > 0, `${id} must have title`);
    assert.ok(typeof def.description === "string" && def.description.length > 0, `${id} must have description`);
    assert.ok(typeof def.mutates === "boolean", `${id} must have mutates flag`);
    assert.ok(["LOW", "MEDIUM", "HIGH"].includes(def.risk), `${id} must have valid risk`);
    assert.ok(typeof def.requiresApproval === "boolean", `${id} must have requiresApproval flag`);
    assert.equal(typeof def.precondition, "function", `${id} must have precondition function`);
    assert.equal(typeof def.apply, "function", `${id} must have apply function`);
    assert.equal(typeof def.postcondition, "function", `${id} must have postcondition function`);
  }
});

test("OUTPUT: getRemediation returns correct definition for known IDs", () => {
  const restart = getRemediation("RESTART_OWNED_SERVICE");
  assert.ok(restart, "RESTART_OWNED_SERVICE must exist");
  assert.equal(restart!.mutates, true, "RESTART_OWNED_SERVICE must mutate");
  assert.equal(restart!.action, "restart_service");
  assert.equal(restart!.risk, "MEDIUM");

  const evidence = getRemediation("COLLECT_PORT_HEALTH_EVIDENCE");
  assert.ok(evidence, "COLLECT_PORT_HEALTH_EVIDENCE must exist");
  assert.equal(evidence!.mutates, false, "evidence collection must not mutate");
  assert.equal(evidence!.action, "collect_evidence");
});

test("OUTPUT: getRemediation returns undefined for unknown IDs", () => {
  assert.equal(getRemediation("NONEXISTENT"), undefined);
  assert.equal(getRemediation(""), undefined);
});

test("OUTPUT: APPROVED_REMEDIATION_IDS contains all IDs", () => {
  assert.equal(APPROVED_REMEDIATION_IDS.length, 44);
  assert.ok(APPROVED_REMEDIATION_IDS.includes("VERIFY_RUNTIME_REQUIREMENT"));
  assert.ok(APPROVED_REMEDIATION_IDS.includes("RESTART_OWNED_SERVICE"));
  assert.ok(APPROVED_REMEDIATION_IDS.includes("COLLECT_PORT_HEALTH_EVIDENCE"));
  assert.ok(APPROVED_REMEDIATION_IDS.includes("NORMALIZE_UNIT_PLACEHOLDERS"));
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Audit Trail
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: AuditTrail records events with timestamps and redacts secrets", () => {
  const trail = new AuditTrail({ deploymentJobId: "job-trail" });
  trail.record("test.event", "STARTED", { data: { apiKey: "sk-secret123" } });
  assert.equal(trail.events.length, 1);
  const event = trail.events[0];
  assert.equal(event.type, "test.event");
  assert.equal(event.deploymentJobId, "job-trail");
  assert.equal(event.state, "STARTED");
  assert.ok(typeof event.timestamp === "string" && event.timestamp.endsWith("Z"), "timestamp must be ISO UTC");
  assert.doesNotMatch(JSON.stringify(event), /sk-secret123/, "secrets must be redacted in audit trail");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Explainability Report
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: createExplainabilityReport produces complete report structure", () => {
  const report = createExplainabilityReport({
    outcome: "SUCCESS",
    diagnosis: {
      rootCause: "runtime mismatch", classification: "RUNTIME", owner: "INFRA",
      confidence: 0.9, failureSignature: "sig", action: "AUTO_REMEDIATE",
      remediationId: "VERIFY_RUNTIME_VERSION", reason: "version evidence needed", evidence: [],
    },
    owner: "INFRA",
    evidence: [{ stdoutTail: "node v16 found" }],
    changed: ["VERIFY_RUNTIME_VERSION"],
    verification: { passed: true, summary: "All checks passed" },
    nextAction: "No action required",
  });

  assert.equal(report.outcome, "SUCCESS");
  assert.equal(report.rootCause, "runtime mismatch");
  assert.equal(report.owner, "INFRA");
  assert.ok(report.evidence.length > 0, "must include evidence entries");
  assert.deepEqual(report.changed, ["VERIFY_RUNTIME_VERSION"]);
  assert.equal(report.verificationResult, "All checks passed");
  assert.equal(report.nextAction, "No action required");
});

test("OUTPUT: createExplainabilityReport handles minimal input gracefully", () => {
  const report = createExplainabilityReport({ outcome: "FAILED" });
  assert.equal(report.outcome, "FAILED");
  assert.equal(report.rootCause, "No root cause was established.");
  assert.ok(report.whatHappened.length > 0, "must have whatHappened text");
  assert.ok(report.nextAction.length > 0, "must have nextAction text");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Approved Remediations constant
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: APPROVED_REMEDIATIONS constant matches registry keys", () => {
  assert.equal(APPROVED_REMEDIATIONS.length, REMEDIATION_REGISTRY.size);
  for (const id of APPROVED_REMEDIATIONS) {
    assert.ok(REMEDIATION_REGISTRY.has(id), `APPROVED_REMEDIATIONS ${id} must be in registry`);
  }
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Allowed Actions constant
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: ALLOWED_ACTIONS contains exactly the 7 safe action types", () => {
  assert.equal(ALLOWED_ACTIONS.length, 7);
  const expected = ["collect_evidence", "verify_runtime", "verify_package_manager", "review_service_unit", "review_working_directory", "restart_service", "apply_remediation"];
  for (const action of expected) {
    assert.ok(ALLOWED_ACTIONS.includes(action as typeof ALLOWED_ACTIONS[number]), `${action} must be in ALLOWED_ACTIONS`);
  }
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: DoctorService full pipeline output
// ═══════════════════════════════════════════════════════════════

class OutputTrackingExecutor implements DoctorExecutor {
  callLog: string[] = [];
  async preValidate() { this.callLog.push("preValidate"); return { passed: true, summary: "pre OK" }; }
  async collectEvidence() { this.callLog.push("collectEvidence"); return { bounded: true }; }
  async applyRemediation() { this.callLog.push("applyRemediation"); return { succeeded: true, summary: "applied" }; }
  async postValidate() { this.callLog.push("postValidate"); return { passed: true, summary: "post OK" }; }
  async resumeDeployment() { this.callLog.push("resumeDeployment"); return { succeeded: true, deploymentRunId: "run-out", summary: "deployed" }; }
  async canaryCheck() { this.callLog.push("canaryCheck"); return { passed: true, summary: "canary OK" }; }
  async promote() { this.callLog.push("promote"); return { succeeded: true, summary: "promoted" }; }
  async restart() { this.callLog.push("restart"); return { succeeded: true, summary: "restarted" }; }
  async healthCheck() { this.callLog.push("healthCheck"); return { passed: true, summary: "healthy" }; }
  async rollback() { this.callLog.push("rollback"); return { succeeded: true, summary: "rolled back" }; }
}

test("OUTPUT: clean unapproved plan returns WAITING_FOR_NEXT_STEP", async () => {
  const result = await new DoctorService().run({
    deploymentJobId: "job-clean-unapproved",
    plan: cleanPlan,
    detectedStack: cleanPlan.detection,
    startCommand: "gunicorn app:app",
    workingDirectory: "/opt/launchforge/app/releases/1",
    transferManifest: ["app.py"],
  });
  assert.equal(result.status, "WAITING_FOR_NEXT_STEP");
  assert.equal(result.policy?.decision, "CONTINUE_EXISTING_DEPLOYMENT");
  assert.equal(result.outcome, undefined, "unapproved plan must not set outcome");
  assert.ok(result.auditTrail!.length > 0, "must have audit trail events");
  assert.ok(result.auditTrail!.some(e => e.type === "doctor.started"), "must have doctor.started event");
  assert.ok(result.auditTrail!.some(e => e.type === "context.built"), "must have context.built event");
  assert.ok(result.auditTrail!.some(e => e.type === "audit.started"), "must have audit.started event");
});

test("OUTPUT: approved clean plan produces SUCCESS with full executor chain", async () => {
  const executor = new OutputTrackingExecutor();
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-approved-success",
    approved: true,
    plan: cleanPlan,
    transferManifest: ["app.py"],
  });
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.status, "VERIFIED");
  assert.ok(result.report, "must have explainability report");
  assert.equal(result.report!.outcome, "SUCCESS");
  assert.ok(typeof result.report!.verificationResult === "string" && result.report!.verificationResult.length > 0, "verificationResult must be a non-empty string");
  assert.deepEqual(executor.callLog, ["preValidate", "resumeDeployment", "canaryCheck", "promote", "healthCheck"], "executor must be called in correct order");
  assert.equal(result.failureSignature, undefined, "no failure signature on success");
});

test("OUTPUT: remediation failure produces ESCALATED without resumeDeployment", async () => {
  const executor = new OutputTrackingExecutor();
  executor.applyRemediation = async () => ({ succeeded: false, summary: "remediation failed" });
  const result = await new DoctorService(undefined, undefined, undefined, executor).run({
    deploymentJobId: "job-remediation-fail",
    approved: true,
    plan: { ...cleanPlan, valid: false, errors: ["systemd failed to load unit"] },
  });
  assert.equal(result.outcome, "ESCALATED");
  assert.ok(!executor.callLog.includes("resumeDeployment"), "must NOT call resumeDeployment after remediation failure");
  assert.ok(result.error || result.report, "must explain the escalation");
  assert.ok(result.error, "must have error message");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Knowledge Base Learning
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: KnowledgeBase records and retrieves learned cases", () => {
  const kb = new KnowledgeBase(":memory:");
  const recorded = kb.record({
    failureSignature: "test-sig-001",
    rootCause: "runtime mismatch",
    owner: "INFRA",
    confidence: 0.9,
    remediationId: "VERIFY_RUNTIME_VERSION",
    evidence: [{ stdoutTail: "node v16" }],
    verification: { passed: true, summary: "verified" },
    outcome: "SUCCESS",
  });
  assert.equal(recorded.failureSignature, "test-sig-001");
  assert.equal(recorded.rootCause, "runtime mismatch");
  assert.equal(recorded.successCount, 1);
  assert.equal(recorded.failureCount, 0);
  assert.equal(recorded.trusted, false, "single success must not be trusted yet");

  const found = kb.find("test-sig-001");
  assert.ok(found, "must find the recorded case");
  assert.equal(found!.successCount, 1);

  // Record another success - still not trusted (needs 3+ successes)
  kb.record({
    failureSignature: "test-sig-001", rootCause: "runtime mismatch", owner: "INFRA",
    confidence: 0.9, remediationId: "VERIFY_RUNTIME_VERSION", outcome: "SUCCESS",
  });
  const updated = kb.find("test-sig-001");
  assert.equal(updated!.successCount, 2);
  assert.equal(updated!.trusted, false, "2 successes must not be trusted (needs 3+)");
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT VERIFICATION: Failure context extraction
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: failureSignature strips rollback text and normalizes", () => {
  const withRollback = {
    failedCommand: "systemctl restart app",
    stderr: "Error: Unit not found",
    executionError: "Step exited with code 1. Documented rollback: Release the reserved port.",
  };
  const withoutRollback = {
    failedCommand: "systemctl restart app",
    stderr: "Error: Unit not found",
    executionError: "Step exited with code 1.",
  };
  // Both must produce the same signature (rollback text is stripped)
  assert.equal(failureSignature(withRollback), failureSignature(withoutRollback));
});
