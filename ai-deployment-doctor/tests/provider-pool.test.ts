import test from "node:test";
import assert from "node:assert/strict";
import { DoctorLlmClient, llmPoolFromEnv } from "../src/diagnosis/kimi-client.js";

const diagnosis = {
  rootCause: "x", classification: "NETWORK", owner: "INFRA", confidence: 0.9,
  failureSignature: "sig", action: "COLLECT_EVIDENCE", remediationId: "",
  reason: "r", evidence: [],
};
const okResponse = () => new Response(JSON.stringify({
  choices: [{ message: { content: JSON.stringify(diagnosis) } }],
}), { status: 200, headers: { "content-type": "application/json" } });

test("pool built from env: groq + fallback + provider-2, no keys in status", () => {
  const pool = llmPoolFromEnv({
    GROQ_API_KEY: "k1", GROQ_API_KEY_FALLBACK: "k2",
    LLM_API_KEY_2: "k3", LLM_BASE_URL_2: "https://api.example.com/v1",
    LLM_MODEL_2: "strong-model",
  });
  assert.deepEqual(pool.map((p) => p.name), ["groq", "groq-fallback", "provider-2"]);
  assert.equal(pool[0].model, "openai/gpt-oss-120b");
  const status = new DoctorLlmClient(pool).providerStatus();
  assert.equal(status.length, 3);
  assert.ok(!JSON.stringify(status).includes("k1"));
  assert.deepEqual(llmPoolFromEnv({}), []);
});

test("load distributed round-robin across providers", async () => {
  const hosts: string[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    hosts.push(new URL(url).host);
    return okResponse();
  }) as typeof fetch;
  try {
    const client = new DoctorLlmClient([
      { name: "a", provider: "groq", apiKey: "k", baseUrl: "https://a.example/v1", model: "m1" },
      { name: "b", provider: "openai-compatible", apiKey: "k", baseUrl: "https://b.example/v1", model: "m2" },
    ]);
    await client.diagnose({});
    await new Promise((r) => setTimeout(r, 5));
    await client.diagnose({});
    assert.deepEqual(hosts, ["a.example", "b.example"]);
  } finally { globalThis.fetch = original; }
});

test("failover on 429 with cooldown, other provider serves", async () => {
  const hosts: string[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    const host = new URL(url).host;
    hosts.push(host);
    if (host === "a.example") return new Response("rate", { status: 429 });
    return okResponse();
  }) as typeof fetch;
  try {
    const client = new DoctorLlmClient([
      { name: "a", provider: "groq", apiKey: "k", baseUrl: "https://a.example/v1", model: "m1" },
      { name: "b", provider: "openai-compatible", apiKey: "k", baseUrl: "https://b.example/v1", model: "m2" },
    ]);
    const result = await client.diagnose({});
    assert.equal(result.classification, "NETWORK");
    assert.deepEqual(hosts, ["a.example", "b.example"]);
    const status = client.providerStatus();
    assert.equal(status.find((p) => p.name === "a")?.healthy, false);
    assert.equal(status.find((p) => p.name === "a")?.lastErrorStatus, 429);
    assert.equal(status.find((p) => p.name === "b")?.healthy, true);
  } finally { globalThis.fetch = original; }
});
