import test from "node:test";
import assert from "node:assert/strict";
import { DoctorLlmClient, llmConfigFromEnv } from "../src/diagnosis/kimi-client.js";
import { lookupKnownFailure } from "../src/knowledge-base/index.js";
import { DoctorService } from "../src/doctor/service.js";
import type { DoctorExecutor } from "../src/types.js";

const cleanPlan = {
  valid: true,
  detection: { runtime: "python", package_manager: "pip", start_cmd: "uvicorn app:app" },
  strategy: { strategy: "NATIVE" },
  resources: {
    deployment_path: "/opt/launchforge/app",
    release_directory: "/opt/launchforge/app/releases/1",
    service_name: "launchforge-app",
  },
  artifacts: [], errors: [],
};

class FakeExecutor implements DoctorExecutor {
  calls: string[] = [];
  applied: string[] = [];
  async preValidate() { this.calls.push("pre"); return { passed: true, summary: "preconditions passed" }; }
  async collectEvidence() { this.calls.push("evidence"); return { failedStepId: "START_SERVICE", journalTail: "bounded", bounded: true }; }
  async applyRemediation(id: string) { this.calls.push("apply"); this.applied.push(id); return { succeeded: true, summary: `applied ${id}` }; }
  async postValidate() { this.calls.push("post"); return { passed: true, summary: "postconditions passed" }; }
  async resumeDeployment() { this.calls.push("resume"); return { succeeded: true, deploymentRunId: "run-1", summary: "deployment finished" }; }
  async canaryCheck() { this.calls.push("canary"); return { passed: true, summary: "canary passed" }; }
  async promote() { this.calls.push("promote"); return { succeeded: true, summary: "promoted" }; }
  async restart() { this.calls.push("restart"); return { succeeded: true, summary: "restarted" }; }
  async healthCheck() { this.calls.push("health"); return { passed: true, summary: "all health checks passed" }; }
  async rollback() { this.calls.push("rollback"); return { succeeded: true, summary: "rolled back" }; }
}

const deterministicService = (executor: DoctorExecutor) =>
  new DoctorService(
    new DoctorLlmClient({ provider: "none", apiKey: "", baseUrl: "", model: "" }),
    undefined, undefined, executor);

test("LLM config: no key means deterministic mode, never an error", () => {
  const config = llmConfigFromEnv({});
  assert.equal(config.provider, "none");
  const client = new DoctorLlmClient(config);
  assert.equal(client.configured, false);
  assert.deepEqual(client.mode(), {
    mode: "deterministic", provider: "none", model: "", llmConfigured: false, providers: [],
  });
});

test("LLM config: Groq is supported with sane defaults and preferred in auto", () => {
  const groq = llmConfigFromEnv({ GROQ_API_KEY: "gsk-test" });
  assert.equal(groq.provider, "groq");
  assert.equal(groq.baseUrl, "https://api.groq.com/openai");
  assert.equal(groq.model, "openai/gpt-oss-120b");
  assert.ok(groq.fallbackModel);
  assert.equal(llmConfigFromEnv({ GROQ_API_KEY: "g", KIMI_API_KEY: "k" }).provider, "groq");
  assert.equal(llmConfigFromEnv({ KIMI_API_KEY: "k" }).provider, "kimi");
  assert.equal(
    llmConfigFromEnv({ GROQ_API_KEY: "g", KIMI_API_KEY: "k", DOCTOR_LLM_PROVIDER: "kimi" }).provider,
    "kimi");
  assert.equal(
    llmConfigFromEnv({ GROQ_API_KEY: "g", DOCTOR_LLM_PROVIDER: "deterministic" }).provider,
    "none");
  // Asking for a provider without its key degrades to deterministic.
  assert.equal(llmConfigFromEnv({ DOCTOR_LLM_PROVIDER: "groq" }).provider, "none");
  assert.equal(llmConfigFromEnv({ DOCTOR_LLM_PROVIDER: "kimi" }).provider, "none");
});

test("known signatures map to approved remediations without an LLM", () => {
  const cases: Array<[string, string]> = [
    ["Main process exited, status=203/EXEC Failed to execute caddy: No such file", "REPAIR_LAUNCHER"],
    ["Failed to change to directory /opt/app: status=200/CHDIR", "REPAIR_WORKING_DIRECTORY"],
    ["Failed to determine user credentials status=217/USER", "REPAIR_SERVICE_IDENTITY"],
    ["Failed to set up mount namespacing status=226/NAMESPACE", "REPAIR_SERVICE_IDENTITY"],
    ["Unit launchforge-app.service not found", "REINSTALL_SERVICE_UNIT"],
    ["ModuleNotFoundError: No module named 'flask'", "REINSTALL_PYTHON_DEPENDENCIES"],
    ["Error: Cannot find module 'express'", "REINSTALL_NODE_DEPENDENCIES"],
    ["Error: adapting config using caddyfile: unrecognized directive", "REPAIR_CADDY_CONFIG"],
    ["Memory cgroup out of memory: Killed process 123", "ADD_SWAP"],
    ["OSError: No space left on device", "CLEAN_DISK"],
    ["Temporary failure in name resolution", "REPAIR_DNS"],
    ["Failed to load environment files: No such file", "REPAIR_ENV_FILE"],
    ["caddy: command not found", "INSTALL_SYSTEM_TOOL"],
    ["uvicorn: command not found", "REINSTALL_VENV_TOOL"],
    ["Permission denied: /opt/launchforge/app/data/app.db", "REPAIR_PERMISSIONS"],
    ["Start request repeated too quickly", "RESET_FAILED_SERVICE"],
  ];
  for (const [text, expected] of cases) {
    const known = lookupKnownFailure(text);
    assert.ok(known, `must classify: ${text}`);
    assert.equal(known!.remediationId, expected, text);
    assert.equal(known!.safe, true, text);
    assert.ok(known!.rootCause, text);
    assert.ok(known!.nextAction, text);
  }
});

test("no Kimi/Groq key: known failure is fixed deterministically, no escalation", async () => {
  const executor = new FakeExecutor();
  const result = await deterministicService(executor).run({
    deploymentJobId: "job-deterministic-217", approved: true, plan: cleanPlan,
    currentFailure: {
      kind: "deployment_step_failure",
      message: "Start service failed",
      diagnostics: {
        root_cause: "systemd could not set up the service user (217/USER)",
        journal_excerpt: "Failed to determine user credentials status=217/USER",
      },
    },
  });
  assert.equal(result.mode?.mode, "deterministic");
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.remediationId, "REPAIR_SERVICE_IDENTITY");
  assert.deepEqual(executor.applied, ["REPAIR_SERVICE_IDENTITY"]);
  assert.ok(executor.calls.includes("resume"));
  assert.doesNotMatch(JSON.stringify(result.report), /Kimi API endpoint and key/);
});

test("no LLM key: module-not-found is fixed deterministically", async () => {
  const executor = new FakeExecutor();
  const result = await deterministicService(executor).run({
    deploymentJobId: "job-deterministic-module", approved: true, plan: cleanPlan,
    currentFailure: "ModuleNotFoundError: No module named 'flask'",
  });
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.remediationId, "REINSTALL_PYTHON_DEPENDENCIES");
});

test("no LLM key: unknown failure reports evidence, never 'verify the Kimi key'", async () => {
  const executor = new FakeExecutor();
  const result = await deterministicService(executor).run({
    deploymentJobId: "job-deterministic-unknown", approved: true, plan: cleanPlan,
    currentFailure: { kind: "deployment_step_failure", message: "quantum widget returned an opaque failure" },
  });
  assert.equal(result.mode?.mode, "deterministic");
  assert.equal(result.diagnosis?.classification, "UNKNOWN");
  assert.equal(result.outcome, "ESCALATED");
  assert.doesNotMatch(result.error ?? "", /Kimi/i);
  assert.doesNotMatch(result.report?.nextAction ?? "", /Verify the Kimi/i);
  assert.match(result.report?.nextAction ?? "", /AI Doctor collected the evidence/i);
  assert.ok(result.evidence!.length >= 1);
});

test("invalid Groq key falls back to deterministic instead of escalating for the key", async () => {
  const executor = new FakeExecutor();
  // Unreachable endpoint stands in for an invalid/unreachable provider.
  const client = new DoctorLlmClient({
    provider: "groq", apiKey: "gsk-invalid", baseUrl: "http://127.0.0.1:1", model: "openai/gpt-oss-120b",
  });
  const result = await new DoctorService(client, undefined, undefined, executor).run({
    deploymentJobId: "job-invalid-groq-known", approved: true, plan: cleanPlan,
    currentFailure: "ModuleNotFoundError: No module named 'flask'",
  });
  // Known signatures never consult the LLM, so a bad key cannot block them.
  assert.equal(result.outcome, "SUCCESS");
  assert.equal(result.remediationId, "REINSTALL_PYTHON_DEPENDENCIES");
});

test("invalid Groq key with unknown failure still produces a full report", async () => {
  const executor = new FakeExecutor();
  const client = new DoctorLlmClient({
    provider: "groq", apiKey: "gsk-invalid", baseUrl: "http://127.0.0.1:1", model: "openai/gpt-oss-120b",
  });
  const result = await new DoctorService(client, undefined, undefined, executor).run({
    deploymentJobId: "job-invalid-groq-unknown", approved: true, plan: cleanPlan,
    currentFailure: { kind: "deployment_step_failure", message: "opaque quantum failure" },
  });
  assert.equal(result.mode?.mode, "llm");
  assert.ok(result.mode?.fallbackReason, "fallback reason must be reported honestly");
  assert.equal(result.diagnosis?.classification, "UNKNOWN");
  assert.doesNotMatch(result.report?.nextAction ?? "", /Verify the .* API endpoint and key/i);
});

test("app-code crash is a user action with traceback, never auto-mutated", async () => {
  const executor = new FakeExecutor();
  const result = await deterministicService(executor).run({
    deploymentJobId: "job-app-crash", approved: true, plan: cleanPlan,
    currentFailure: "Traceback (most recent call last):\n  File \"app.py\", line 12\nSyntaxError: invalid syntax",
  });
  assert.equal(result.outcome, "USER_ACTION_REQUIRED");
  assert.equal(result.diagnosis?.classification, "USER_CODE");
  assert.deepEqual(executor.applied, []);
  assert.match(result.report?.nextAction ?? "", /Fix the file and line/i);
});

test("LLM config: glued DOCTOR_URL is stripped from the model name", () => {
  const config = llmConfigFromEnv({
    GROQ_API_KEY: "gsk-test",
    GROQ_MODEL: "openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010",
  });
  assert.equal(config.model, "openai/gpt-oss-120b");
});
