import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createDoctorServer } from "../src/integration/http.js";
import type { DoctorExecutor, ValidationResult, EvidenceBundle, OperationResult, DeploymentResult } from "../src/types.js";

class IntegrationFakeExecutor implements DoctorExecutor {
  async preValidate(): Promise<ValidationResult> { return { passed: true, summary: "pre OK" }; }
  async collectEvidence(): Promise<EvidenceBundle> { return { bounded: true }; }
  async applyRemediation(): Promise<OperationResult> { return { succeeded: true, summary: "applied" }; }
  async postValidate(): Promise<ValidationResult> { return { passed: true, summary: "post OK" }; }
  async resumeDeployment(): Promise<DeploymentResult> { return { succeeded: true, deploymentRunId: "run-int-1", summary: "deployed" }; }
  async canaryCheck(): Promise<ValidationResult> { return { passed: true, summary: "canary OK" }; }
  async promote(): Promise<OperationResult> { return { succeeded: true, summary: "promoted" }; }
  async restart(): Promise<OperationResult> { return { succeeded: true, summary: "restarted" }; }
  async healthCheck(): Promise<ValidationResult> { return { passed: true, summary: "healthy" }; }
  async rollback(): Promise<OperationResult> { return { succeeded: true, summary: "rolled back" }; }
}

// ═══════════════════════════════════════════════════════════════
// OUTPUT TESTS: Doctor HTTP Server Endpoints
// ═══════════════════════════════════════════════════════════════

function startServer(executor?: DoctorExecutor): Promise<{ server: ReturnType<typeof createDoctorServer>; port: number }> {
  return new Promise((resolve) => {
    const server = createDoctorServer(undefined, executor ?? new IntegrationFakeExecutor());
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, port });
    });
  });
}

function stopServer(server: ReturnType<typeof createDoctorServer>): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function fetchJson(url: string, options?: RequestInit): Promise<{ status: number; body: any }> {
  const response = await fetch(url, options);
  const body = await response.json().catch(() => ({}));
  return { status: response.status, body };
}

test("OUTPUT: GET /health returns 200 with status ok", async () => {
  const { server, port } = await startServer();
  try {
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/health`);
    assert.equal(status, 200, "health endpoint must return 200");
    assert.equal(body.status, "ok", "health must return status: ok");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: POST /doctor/jobs returns 202 with STARTED for valid request", async () => {
  const { server, port } = await startServer();
  try {
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        deploymentJobId: "test-job-001",
        plan: { valid: true, detection: { runtime: "python" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/app", release_directory: "/opt/app/releases/1" }, artifacts: [], errors: [] },
        detectedStack: { runtime: "python" },
        startCommand: "gunicorn app:app",
        workingDirectory: "/opt/app/releases/1",
        transferManifest: ["app.py"],
      }),
    });
    assert.equal(status, 202, "must return 202 ACCEPTED");
    assert.equal(body.deploymentJobId, "test-job-001", "must echo the deploymentJobId");
    assert.equal(body.status, "STARTED", "must report STARTED status");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: POST /doctor/jobs returns 422 for missing deploymentJobId", async () => {
  const { server, port } = await startServer();
  try {
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ plan: {} }),
    });
    assert.equal(status, 422, "must return 422 for missing deploymentJobId");
    assert.ok(body.error, "must have error message");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: GET /doctor/jobs/:id returns 202 RUNNING for active job", async () => {
  const { server, port } = await startServer();
  try {
    // Submit a job first
    await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        deploymentJobId: "test-job-poll",
        plan: { valid: true, detection: { runtime: "python" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/app", release_directory: "/opt/app/releases/1" }, artifacts: [], errors: [] },
        detectedStack: { runtime: "python" },
        startCommand: "gunicorn app:app",
        workingDirectory: "/opt/app/releases/1",
      }),
    });
    // Poll the job
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs/test-job-poll`);
    assert.ok([200, 202].includes(status), `must return 200 or 202, got ${status}`);
    assert.equal(body.deploymentJobId, "test-job-poll");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: GET /doctor/jobs/:id returns 404 for unknown job", async () => {
  const { server, port } = await startServer();
  try {
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs/nonexistent`);
    assert.equal(status, 404, "must return 404 for unknown job");
    assert.ok(body.error, "must have error message");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: POST /doctor/jobs/:id/continue returns 202 for existing job", async () => {
  const { server, port } = await startServer();
  try {
    // Submit a job
    await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        deploymentJobId: "test-job-continue",
        plan: { valid: true, detection: { runtime: "python" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/app", release_directory: "/opt/app/releases/1" }, artifacts: [], errors: [] },
        detectedStack: { runtime: "python" },
        startCommand: "gunicorn app:app",
        workingDirectory: "/opt/app/releases/1",
      }),
    });
    // Continue the job
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs/test-job-continue/continue`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true }),
    });
    assert.equal(status, 202, "must return 202 ACCEPTED");
    assert.equal(body.deploymentJobId, "test-job-continue");
    assert.equal(body.status, "STARTED");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: POST /doctor/jobs/:id/continue returns 404 for unknown job", async () => {
  const { server, port } = await startServer();
  try {
    const { status, body } = await fetchJson(`http://127.0.0.1:${port}/doctor/jobs/unknown/continue`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true }),
    });
    assert.equal(status, 404, "must return 404 for unknown job");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: GET /unknown returns 404", async () => {
  const { server, port } = await startServer();
  try {
    const { status } = await fetchJson(`http://127.0.0.1:${port}/unknown`);
    assert.equal(status, 404, "must return 404 for unknown routes");
  } finally {
    await stopServer(server);
  }
});

test("OUTPUT: doctor status callbacks are fired during job execution", async () => {
  const statuses: string[] = [];
  const { server, port } = await startServer();
  try {
    // Submit a job with statusCallbackUrl pointing to our mock server
    const mockServer = createServer((req, res) => {
      let data = "";
      req.on("data", chunk => data += chunk);
      req.on("end", () => {
        try {
          const body = JSON.parse(data);
          if (body.status) statuses.push(body.status);
        } catch {}
        res.writeHead(200);
        res.end("ok");
      });
    });
    await new Promise<void>(resolve => mockServer.listen(0, "127.0.0.1", resolve));
    const mockAddr = mockServer.address();
    const mockPort = typeof mockAddr === "object" && mockAddr ? mockAddr.port : 0;

    await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        deploymentJobId: "test-callbacks",
        statusCallbackUrl: `http://127.0.0.1:${mockPort}/callback`,
        plan: { valid: true, detection: { runtime: "python" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/app", release_directory: "/opt/app/releases/1" }, artifacts: [], errors: [] },
        detectedStack: { runtime: "python" },
        startCommand: "gunicorn app:app",
        workingDirectory: "/opt/app/releases/1",
        transferManifest: ["app.py"],
      }),
    });

    // Wait for callbacks to fire
    await new Promise(resolve => setTimeout(resolve, 2000));

    assert.ok(statuses.length > 0, "must have received at least one status callback");
    assert.ok(statuses.includes("STARTED"), "must fire STARTED callback");
    assert.ok(statuses.includes("CONTEXT_BUILT"), "must fire CONTEXT_BUILT callback");
    assert.ok(statuses.includes("AUDITING"), "must fire AUDITING callback");
    assert.ok(statuses.includes("WAITING_FOR_NEXT_STEP"), "must fire WAITING_FOR_NEXT_STEP callback for clean plan");

    mockServer.close();
  } finally {
    await stopServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════
// OUTPUT TESTS: Approved Flow Result Callback
// ═══════════════════════════════════════════════════════════════

test("OUTPUT: approved clean flow fires result callback with SUCCESS outcome", async () => {
  let resultPayload: any = null;
  const { server, port } = await startServer();
  try {
    const resultServer = createServer((req, res) => {
      let data = "";
      req.on("data", chunk => data += chunk);
      req.on("end", () => {
        try { resultPayload = JSON.parse(data); } catch {}
        res.writeHead(200);
        res.end("ok");
      });
    });
    await new Promise<void>(resolve => resultServer.listen(0, "127.0.0.1", resolve));
    const resultAddr = resultServer.address();
    const resultPort = typeof resultAddr === "object" && resultAddr ? resultAddr.port : 0;

    await fetchJson(`http://127.0.0.1:${port}/doctor/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        deploymentJobId: "test-result-callback",
        approved: true,
        resultCallbackUrl: `http://127.0.0.1:${resultPort}/result`,
        plan: { valid: true, detection: { runtime: "python" }, strategy: { strategy: "NATIVE" }, resources: { deployment_path: "/opt/app", release_directory: "/opt/app/releases/1" }, artifacts: [], errors: [] },
        detectedStack: { runtime: "python" },
        startCommand: "gunicorn app:app",
        workingDirectory: "/opt/app/releases/1",
        transferManifest: ["app.py"],
      }),
    });

    // Wait for the result callback
    await new Promise(resolve => setTimeout(resolve, 3000));

    assert.ok(resultPayload, "result callback must have been called");
    assert.equal(resultPayload.outcome, "SUCCESS", "outcome must be SUCCESS");
    assert.equal(resultPayload.status, "VERIFIED", "status must be VERIFIED");
    assert.ok(resultPayload.report, "must include explainability report");
    assert.equal(resultPayload.report.outcome, "SUCCESS");
    assert.ok(resultPayload.report.verificationResult, "report must have verificationResult");

    resultServer.close();
  } finally {
    await stopServer(server);
  }
});
