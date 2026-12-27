import { validateDiagnosis } from "./schema.js";
import type { DiagnosisResult, DoctorMode } from "../types.js";

/**
 * Optional LLM diagnosis client (Groq or a Kimi-compatible endpoint).
 *
 * The LLM is an enhancement for UNKNOWN failures only. With no key
 * configured - or DOCTOR_LLM_PROVIDER=deterministic - the Doctor runs
 * fully in deterministic mode (known-signature KB + approved
 * remediations) and must never escalate solely because an LLM is absent.
 * Provider selection (auto): Groq first (the configured stack), then Kimi.
 */
export type LlmProvider = "groq" | "kimi" | "openai-compatible" | "none";

export interface LlmConfig {
  /** Display name in the provider pool (never a key). */
  name?: string;
  provider: LlmProvider;
  apiKey: string;
  baseUrl: string;
  model: string;
  fallbackModel?: string;
}

/** Back-compat alias: the original Kimi-only config shape. */
export interface KimiConfig { apiKey: string; baseUrl: string; model: string; fallbackModel?: string; }

type Env = Record<string, string | undefined>;

// Cut a value glued to the next .env key (older start scripts appending
// DOCTOR_URL=... to a file without trailing newline produced model
// "openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010" in status logs).
export const unglueEnvValue = (value: string | undefined): string | undefined => {
  if (value === undefined) return undefined;
  const glued = value.search(/[A-Z][A-Z0-9_]{2,}=/);
  return (glued >= 0 ? value.slice(0, glued) : value).trim();
};
const processEnv = (): Env =>
  ((globalThis as { process?: { env?: Env } }).process?.env ?? {});

export const llmConfigFromEnv = (env: Env = processEnv()): LlmConfig => {
  const requested = (env.DOCTOR_LLM_PROVIDER ?? "auto").trim().toLowerCase();
  const groqKey = (env.GROQ_API_KEY ?? "").trim();
  const kimiKey = (env.KIMI_API_KEY ?? "").trim();
  const groq: LlmConfig = {
    provider: "groq",
    apiKey: groqKey,
    baseUrl: (env.GROQ_BASE_URL ?? "https://api.groq.com/openai").replace(/\/$/, ""),
    model: unglueEnvValue(env.GROQ_MODEL) || "openai/gpt-oss-120b",
    fallbackModel: unglueEnvValue(env.GROQ_FALLBACK_MODEL) || "llama-3.3-70b-versatile",
  };
  const kimi: LlmConfig = {
    provider: "kimi",
    apiKey: kimiKey,
    baseUrl: (env.KIMI_BASE_URL ?? "https://api.hcnsec.cn/").replace(/\/$/, ""),
    model: unglueEnvValue(env.KIMI_MODEL) || "kimi-k3",
    fallbackModel: unglueEnvValue(env.KIMI_FALLBACK_MODEL) ?? "",
  };
  if (requested === "deterministic" || requested === "none" || requested === "off") {
    return { provider: "none", apiKey: "", baseUrl: "", model: "" };
  }
  if (requested === "groq") return groqKey ? groq : { provider: "none", apiKey: "", baseUrl: "", model: "" };
  if (requested === "kimi") return kimiKey ? kimi : { provider: "none", apiKey: "", baseUrl: "", model: "" };
  // auto (default): Groq, then Kimi, then deterministic.
  if (groqKey) return groq;
  if (kimiKey) return kimi;
  return { provider: "none", apiKey: "", baseUrl: "", model: "" };
};

/**
 * Provider pool: every configured API shares the diagnosis load.
 * GROQ_API_KEY + GROQ_API_KEY_FALLBACK (same Groq models), a generic
 * OpenAI-compatible second provider (LLM_API_KEY_2 / LLM_BASE_URL_2 /
 * LLM_MODEL_2, display name LLM_PROVIDER_NAME_2), and Kimi. Keys come
 * only from .env; status reporting exposes names/models/health only.
 */
export const llmPoolFromEnv = (env: Env = processEnv()): LlmConfig[] => {
  const requested = (env.DOCTOR_LLM_PROVIDER ?? "auto").trim().toLowerCase();
  if (["deterministic", "none", "off"].includes(requested)) return [];
  const groqModel = unglueEnvValue(env.GROQ_MODEL) || "openai/gpt-oss-120b";
  const groqBase = (env.GROQ_BASE_URL ?? "https://api.groq.com/openai").replace(/\/$/, "");
  const pool: LlmConfig[] = [];
  const add = (cfg: LlmConfig) => { if (cfg.apiKey) pool.push(cfg); };
  if (requested === "auto" || requested === "groq") {
    add({ name: "groq", provider: "groq", apiKey: (env.GROQ_API_KEY ?? "").trim(),
      baseUrl: groqBase, model: groqModel,
      fallbackModel: unglueEnvValue(env.GROQ_FALLBACK_MODEL) || "llama-3.3-70b-versatile" });
    add({ name: "groq-fallback", provider: "groq",
      apiKey: (env.GROQ_API_KEY_FALLBACK ?? "").trim(),
      baseUrl: groqBase, model: groqModel,
      fallbackModel: unglueEnvValue(env.GROQ_FALLBACK_MODEL) || "llama-3.3-70b-versatile" });
  }
  if (requested === "auto" || requested === "llm2" || requested === "openai-compatible") {
    add({ name: (env.LLM_PROVIDER_NAME_2 ?? "provider-2").trim() || "provider-2",
      provider: "openai-compatible",
      apiKey: (env.LLM_API_KEY_2 ?? "").trim(),
      baseUrl: (env.LLM_BASE_URL_2 ?? "").replace(/\/$/, ""),
      model: unglueEnvValue(env.LLM_MODEL_2) || "",
      fallbackModel: unglueEnvValue(env.LLM_FALLBACK_MODEL_2) ?? "" });
  }
  if (requested === "auto" || requested === "kimi") {
    add({ name: "kimi", provider: "kimi", apiKey: (env.KIMI_API_KEY ?? "").trim(),
      baseUrl: (env.KIMI_BASE_URL ?? "https://api.hcnsec.cn/").replace(/\/$/, ""),
      model: unglueEnvValue(env.KIMI_MODEL) || "kimi-k3",
      fallbackModel: unglueEnvValue(env.KIMI_FALLBACK_MODEL) ?? "" });
  }
  return pool.filter((c) => c.baseUrl && c.model);
};

export interface ProviderStatus {
  name: string; provider: string; model: string; healthy: boolean;
  cooldownUntil?: string; lastErrorStatus?: number;
}

export const kimiConfigFromEnv = (env: Env = processEnv()): KimiConfig => ({
  apiKey: env.KIMI_API_KEY ?? "",
  baseUrl: (env.KIMI_BASE_URL ?? "https://api.hcnsec.cn/").replace(/\/$/, ""),
  model: unglueEnvValue(env.KIMI_MODEL) || "kimi-k3",
  fallbackModel: unglueEnvValue(env.KIMI_FALLBACK_MODEL) ?? "",
});

export function doctorModeFromConfig(config: LlmConfig): DoctorMode {
  if (config.provider === "none" || !config.apiKey) {
    return { mode: "deterministic", provider: "none", model: "", llmConfigured: false };
  }
  return { mode: "llm", provider: config.provider, model: config.model, llmConfigured: true };
}

const SYSTEM_PROMPT = "You are a deployment diagnosis classifier. Return JSON only with rootCause, classification (exactly one of USER_CODE|USER_CONFIG|DEPENDENCY|RUNTIME|ENVIRONMENT|PERMISSION|FILESYSTEM|NETWORK|DNS|TLS|DATABASE|CACHE|PROCESS|SYSTEMD|GUNICORN|UVICORN|NGINX|DOCKER|SERVER|LAUNCHFORGE_ENGINE|PORT_CONFLICT|PROCESS_CONFLICT|STALE_DEPLOYMENT|VOLUME_FAILURE|REVERSE_PROXY_FAILURE|FIREWALL_OR_CONNECTIVITY_FAILURE|APPLICATION_STARTUP_FAILURE|CONFIGURATION_FAILURE|DEPLOYMENT_ORCHESTRATION_FAILURE|UNKNOWN), owner (LAUNCHFORGE|INFRA|USER), confidence (0..1), failureSignature, action (AUTO_REMEDIATE|COLLECT_EVIDENCE|STOP), remediationId, reason, evidence. Never return shell commands, code, URLs with credentials, secrets, or direct server operations. Choose only an approved remediation ID already present in the context.";

function parseSSEStream(raw: string): string {
  const chunks: string[] = [];
  for (const line of raw.split("\n")) {
    if (!line.startsWith("data: ")) continue;
    const data = line.slice(6).trim();
    if (data === "[DONE]") break;
    try {
      const parsed = JSON.parse(data) as { choices?: Array<{ delta?: { content?: string } }> };
      const content = parsed.choices?.[0]?.delta?.content;
      if (content) chunks.push(content);
    } catch { /* skip malformed chunks */ }
  }
  return chunks.join("");
}

function extractJson(text: string): string {
  const stripped = text.replace(/^```json\s*|\s*```$/g, "");
  try { JSON.parse(stripped); return stripped; } catch { /* not direct JSON */ }
  const start = stripped.indexOf("{");
  const end = stripped.lastIndexOf("}");
  if (start !== -1 && end > start) {
    const candidate = stripped.slice(start, end + 1);
    try { JSON.parse(candidate); return candidate; } catch { /* invalid JSON substring */ }
  }
  throw new Error("No valid JSON found in AI response");
}

interface ProviderState {
  config: LlmConfig; lastUsedAt: number; cooldownUntil: number;
  lastErrorStatus?: number;
}

export class DoctorLlmClient {
  private readonly pool: ProviderState[];

  /** Accepts one config (back-compat), a pool, or defaults to the env pool. */
  constructor(config?: LlmConfig | LlmConfig[]) {
    const configs = Array.isArray(config) ? config
      : config ? (config.provider !== "none" && config.apiKey ? [config] : [])
      : llmPoolFromEnv();
    this.pool = configs.map((c) => ({
      config: { name: c.name ?? c.provider, ...c },
      lastUsedAt: 0, cooldownUntil: 0,
    }));
  }

  /** Provider pool status: names/models/health only, never keys. */
  providerStatus(): ProviderStatus[] {
    const now = Date.now();
    return this.pool.map((st) => ({
      name: st.config.name ?? st.config.provider,
      provider: st.config.provider, model: st.config.model,
      healthy: st.cooldownUntil <= now,
      ...(st.cooldownUntil > now
        ? { cooldownUntil: new Date(st.cooldownUntil).toISOString() } : {}),
      ...(st.lastErrorStatus ? { lastErrorStatus: st.lastErrorStatus } : {}),
    }));
  }

  /** Honest mode for status reporting; never includes a key. */
  mode(): DoctorMode {
    if (!this.pool.length) {
      return { mode: "deterministic", provider: "none", model: "",
        llmConfigured: false, providers: [] };
    }
    const first = this.pool[0].config;
    return { mode: "llm", provider: first.name ?? first.provider,
      model: first.model, llmConfigured: true,
      providers: this.providerStatus() };
  }

  get configured(): boolean { return this.pool.length > 0; }

  private endpoint(cfg: LlmConfig, path: string): string {
    return cfg.baseUrl.endsWith("/v1") ? `${cfg.baseUrl}${path}`
      : `${cfg.baseUrl}/v1${path}`;
  }

  /** Least-recently-used healthy providers first: load is distributed
   * across every configured API instead of pressuring one. */
  private orderedPool(): ProviderState[] {
    const now = Date.now();
    return [...this.pool].sort((a, b) => {
      const aCool = a.cooldownUntil > now ? 1 : 0;
      const bCool = b.cooldownUntil > now ? 1 : 0;
      return aCool - bCool || a.lastUsedAt - b.lastUsedAt;
    });
  }

  private penalize(st: ProviderState, status?: number): void {
    st.lastErrorStatus = status;
    const seconds = status === 401 || status === 403 ? 600
      : status === 429 ? 60 : 30;
    st.cooldownUntil = Date.now() + seconds * 1000;
  }

  async verifyReachability(): Promise<{ reachable: boolean; configured: boolean;
      model?: string; error?: string; providers: ProviderStatus[] }> {
    if (!this.configured) {
      return { reachable: false, configured: false, providers: [],
        error: "no LLM key configured (deterministic mode)" };
    }
    let lastError = "";
    for (const st of this.orderedPool()) {
      try {
        const response = await fetch(this.endpoint(st.config, "/models"), {
          method: "GET", signal: AbortSignal.timeout(10_000),
          headers: { Authorization: `Bearer ${st.config.apiKey}` },
        });
        if (!response.ok) {
          this.penalize(st, response.status);
          lastError = `${st.config.name} API answered HTTP ${response.status}`;
          continue;
        }
        const data = await response.json() as { data?: Array<{ id?: string }> };
        const models = (data.data ?? []).map((m) => m.id ?? "").filter(Boolean);
        st.cooldownUntil = 0; st.lastErrorStatus = undefined;
        return { reachable: true, configured: true,
          model: models.includes(st.config.model) ? st.config.model : models[0],
          providers: this.providerStatus() };
      } catch (error) {
        this.penalize(st);
        lastError = `${st.config.name}: ${String(error)}`;
      }
    }
    return { reachable: false, configured: true, error: lastError,
      providers: this.providerStatus() };
  }

  async diagnose(context: Record<string, unknown>): Promise<DiagnosisResult> {
    if (!this.configured) throw new Error("no LLM key configured (deterministic mode)");
    let lastError: Error | undefined;
    // Round-robin (LRU) across the pool with automatic failover on
    // 401/403/429/5xx/timeout; a failing provider cools down while the
    // others keep serving, so no single API carries all the pressure.
    for (const st of this.orderedPool()) {
      const models = [st.config.model, st.config.fallbackModel]
        .filter(Boolean) as string[];
      for (const model of models) {
        try {
          st.lastUsedAt = Date.now();
          const result = await this._callModel(st.config, model, context);
          st.cooldownUntil = 0; st.lastErrorStatus = undefined;
          return result;
        } catch (error) {
          lastError = error instanceof Error ? error : new Error(String(error));
          const status = Number(/HTTP (\d{3})/.exec(lastError.message)?.[1] ?? 0);
          if (status) { this.penalize(st, status); break; }
          this.penalize(st);
        }
      }
    }
    throw lastError ?? new Error("All LLM providers failed");
  }

  private async _callModel(cfg: LlmConfig, model: string,
      context: Record<string, unknown>): Promise<DiagnosisResult> {
    const stream = cfg.provider === "kimi";
    const body = JSON.stringify({
      model, temperature: 0, max_tokens: 1200, stream,
      messages: [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: JSON.stringify(context) },
      ],
    });
    const response = await fetch(this.endpoint(cfg, "/chat/completions"), {
      method: "POST", signal: AbortSignal.timeout(90_000),
      headers: { "Content-Type": "application/json",
        Authorization: `Bearer ${cfg.apiKey}` },
      body,
    });
    if (!response.ok) {
      throw new Error(`${cfg.name ?? cfg.provider} request failed with HTTP ${response.status} (model=${model})`);
    }
    const contentType = response.headers.get("content-type") ?? "";
    if (contentType.includes("text/event-stream") || contentType.includes("text/plain") || contentType.includes("application/octet-stream")) {
      const raw = await response.text();
      const content = parseSSEStream(raw);
      if (!content) throw new Error(`Empty streaming response from model ${model}`);
      return validateDiagnosis(JSON.parse(extractJson(content)));
    }
    const data = await response.json() as { choices?: Array<{ message?: { content?: string } }> };
    const content = data.choices?.[0]?.message?.content ?? "";
    if (!content) throw new Error(`Empty response from model ${model}`);
    return validateDiagnosis(JSON.parse(extractJson(content)));
  }
}

/** Back-compat name; now provider-aware (Groq/Kimi/deterministic). */
export class KimiClient extends DoctorLlmClient {
  constructor(config?: LlmConfig | KimiConfig) {
    super(
      config && "provider" in config
        ? config
        : config
          ? { provider: config.apiKey ? "kimi" : "none", ...config }
          : undefined,
    );
  }
}
