// The host application may provide Node's type declarations; keep this optional
// integration compilable when @types/node is not part of the project.
// @ts-ignore -- runtime dependency is Node.js, but its declarations are optional.
import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { DoctorService, type DoctorRequest } from "../doctor/service.js";
import { DoctorLlmClient } from "../diagnosis/kimi-client.js";
import type { DoctorExecutor } from "../types.js";

// Build stamp reported by /health. Bump this together with the expected
// stamp in start.ps1 and start.sh whenever Doctor behaviour changes: the
// start scripts restart an already-running Doctor whose stamp is missing
// or stale instead of leaving an old process serving forever.
export const DOCTOR_BUILD_STAMP = "2026-12-27-long-step-1";

const jobs = new Map<string, Promise<unknown>>();
const results = new Map<string, unknown>();
const requests = new Map<string, DoctorRequest>();
const json = (res: ServerResponse, status: number, body: unknown) => { res.statusCode = status; res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify(body)); };
const body = async (req: IncomingMessage): Promise<any> => { let data = ""; for await (const chunk of req) data += chunk; return JSON.parse(data || "{}"); };

export function createDoctorServer(doctor?: DoctorService, executor?: DoctorExecutor) {
  const service = doctor ?? new DoctorService(undefined, undefined, undefined, executor);
  const submit = (request: DoctorRequest) => {
    requests.set(request.deploymentJobId, request);
    let correlatedRunId = request.deploymentRunId;
    const job = service.run(request, async (status, detail, deploymentRunId) => {
      if (deploymentRunId) correlatedRunId = deploymentRunId;
      if (request.statusCallbackUrl) await fetch(request.statusCallbackUrl, { method: "POST", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json", ...(process.env.DOCTOR_SHARED_TOKEN ? { "X-Doctor-Token": process.env.DOCTOR_SHARED_TOKEN } : {}) }, body: JSON.stringify({ status, detail, deploymentRunId: correlatedRunId }) }).catch(() => {});
    });
    jobs.set(request.deploymentJobId, job);
    void job.then(async (result) => {
      results.set(request.deploymentJobId, result);
      if (request.resultCallbackUrl) await fetch(request.resultCallbackUrl, { method: "POST", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json", ...(process.env.DOCTOR_SHARED_TOKEN ? { "X-Doctor-Token": process.env.DOCTOR_SHARED_TOKEN } : {}) }, body: JSON.stringify({ ...result as object, deploymentRunId: correlatedRunId }) }).catch(() => {});
    }).catch(async (error) => {
      const result = { deploymentJobId: request.deploymentJobId, status: "FAILED", outcome: "FAILED", error: String(error) };
      results.set(request.deploymentJobId, result);
      if (request.statusCallbackUrl) await fetch(request.statusCallbackUrl, { method: "POST", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json", ...(process.env.DOCTOR_SHARED_TOKEN ? { "X-Doctor-Token": process.env.DOCTOR_SHARED_TOKEN } : {}) }, body: JSON.stringify({ status: "FAILED", detail: "AI Doctor failed; existing deployment flow remains available.", deploymentRunId: correlatedRunId }) }).catch(() => {});
      if (request.resultCallbackUrl) await fetch(request.resultCallbackUrl, { method: "POST", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json", ...(process.env.DOCTOR_SHARED_TOKEN ? { "X-Doctor-Token": process.env.DOCTOR_SHARED_TOKEN } : {}) }, body: JSON.stringify({ ...result, deploymentRunId: correlatedRunId }) }).catch(() => {});
    });
    return job;
  };
  return createServer(async (req, res) => {
    try {
      const path = new URL(req.url ?? "/", "http://localhost").pathname;
      if (req.method === "GET" && path === "/health") return json(res, 200, { status: "ok", mode: new DoctorLlmClient().mode(), build: DOCTOR_BUILD_STAMP, version: DOCTOR_BUILD_STAMP });
      if (process.env.DOCTOR_SHARED_TOKEN && req.headers["x-doctor-token"] !== process.env.DOCTOR_SHARED_TOKEN) return json(res, 401, { error: "doctor token required" });
      if (req.method === "POST" && path === "/doctor/jobs") {
        const request = await body(req) as DoctorRequest;
        if (!request.deploymentJobId) return json(res, 422, { error: "deploymentJobId is required" });
        submit(request);
        return json(res, 202, { deploymentJobId: request.deploymentJobId, status: "STARTED" });
      }
      const continueMatch = path.match(/^\/doctor\/jobs\/([^/]+)\/continue$/);
      if (req.method === "POST" && continueMatch) {
        const id = decodeURIComponent(continueMatch[1]);
        const original = requests.get(id);
        if (!original) return json(res, 404, { error: "doctor job not found" });
        const update = await body(req) as Partial<DoctorRequest>;
        submit({ ...original, ...update, deploymentJobId: id, approved: true });
        return json(res, 202, { deploymentJobId: id, status: "STARTED" });
      }
      const match = path.match(/^\/doctor\/jobs\/([^/]+)$/);
      if (req.method === "GET" && match) { const id = decodeURIComponent(match[1]); if (results.has(id)) return json(res, 200, results.get(id)); if (jobs.has(id)) return json(res, 202, { deploymentJobId: id, status: "RUNNING" }); return json(res, 404, { error: "doctor job not found" }); }
      return json(res, 404, { error: "not found" });
    } catch (error) { return json(res, 400, { error: String(error) }); }
  });
}
