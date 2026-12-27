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
export type LlmProvider = "groq" | "kimi" | "none";

export interface LlmConfig {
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

export class DoctorLlmClient {
  constructor(private readonly config: LlmConfig = llmConfigFromEnv()) {}

  /** Honest mode for status reporting; never includes the key. */
  mode(): DoctorMode {
    return doctorModeFromConfig(this.config);
  }

  get configured(): boolean {
    return this.config.provider !== "none" && Boolean(this.config.apiKey);
  }

  private endpoint(path: string): string {
    // Accept base URLs with or without the /v1 suffix
    // (https://api.groq.com/openai and .../openai/v1 both work).
    return this.config.baseUrl.endsWith("/v1")
      ? `${this.config.baseUrl}${path}`
      : `${this.config.baseUrl}/v1${path}`;
  }

  async verifyReachability(): Promise<{ reachable: boolean; configured: boolean; model?: string; error?: string }> {
    if (!this.configured) {
      // Not an error: deterministic mode is fully capable without an LLM.
      return { reachable: false, configured: false, error: "no LLM key configured (deterministic mode)" };
    }
    try {
      const response = await fetch(this.endpoint("/models"), {
        method: "GET",
        signal: AbortSignal.timeout(10_000),
        headers: { Authorization: `Bearer ${this.config.apiKey}` },
      });
      if (!response.ok) {
        return {
          reachable: false, configured: true,
          error: response.status === 401 || response.status === 403
            ? `${this.config.provider} API key was rejected (HTTP ${response.status})`
            : `${this.config.provider} API answered HTTP ${response.status}`,
        };
      }
      const data = await response.json() as { data?: Array<{ id?: string }> };
      const models = (data.data ?? []).map((m) => m.id ?? "").filter(Boolean);
      return { reachable: true, configured: true, model: models.includes(this.config.model) ? this.config.model : models[0] };
    } catch (error) {
      return { reachable: false, configured: true, error: String(error) };
    }
  }

  async diagnose(context: Record<string, unknown>): Promise<DiagnosisResult> {
    if (!this.configured) throw new Error("no LLM key configured (deterministic mode)");
    const models = [this.config.model, this.config.fallbackModel].filter(Boolean) as string[];
    let lastError: Error | undefined;
    for (const model of models) {
      try {
        return await this._callModel(model, context);
      } catch (error) {
        lastError = error instanceof Error ? error : new Error(String(error));
        if (models.length > 1) continue;
      }
    }
    throw lastError ?? new Error(`All ${this.config.provider} models failed`);
  }

  private async _callModel(model: string, context: Record<string, unknown>): Promise<DiagnosisResult> {
    // Groq answers plain JSON completions reliably; the Kimi-compatible
    // endpoint streams. Both are OpenAI-shaped.
    const stream = this.config.provider === "kimi";
    const body = JSON.stringify({
      model, temperature: 0, max_tokens: 1200, stream,
      messages: [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: JSON.stringify(context) },
      ],
    });

    const response = await fetch(this.endpoint("/chat/completions"), {
      method: "POST",
      signal: AbortSignal.timeout(90_000),
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.config.apiKey}` },
      body,
    });
    if (!response.ok) {
      throw new Error(`${this.config.provider} request failed with HTTP ${response.status} (model=${model})`);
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
          : llmConfigFromEnv(),
    );
  }
}
