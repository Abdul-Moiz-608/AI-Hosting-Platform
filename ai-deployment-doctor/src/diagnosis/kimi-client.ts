import { validateDiagnosis } from "./schema.js";
import type { DiagnosisResult } from "../types.js";

export interface KimiConfig { apiKey: string; baseUrl: string; model: string; fallbackModel?: string; }
export const kimiConfigFromEnv = (env: Record<string, string | undefined> = ((globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {})): KimiConfig => ({
  apiKey: env.KIMI_API_KEY ?? "",
  baseUrl: (env.KIMI_BASE_URL ?? "https://api.hcnsec.cn/").replace(/\/$/, ""),
  model: env.KIMI_MODEL ?? "step-3.7-flash",
  fallbackModel: env.KIMI_FALLBACK_MODEL ?? "Qwen3.8-27B",
});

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

export class KimiClient {
  constructor(private readonly config: KimiConfig = kimiConfigFromEnv()) {}

  async verifyReachability(): Promise<{ reachable: boolean; model?: string; error?: string }> {
    if (!this.config.apiKey) return { reachable: false, error: "KIMI_API_KEY is not configured" };
    try {
      const response = await fetch(`${this.config.baseUrl}/v1/models`, {
        method: "GET",
        signal: AbortSignal.timeout(10_000),
        headers: { Authorization: `Bearer ${this.config.apiKey}` },
      });
      if (!response.ok) return { reachable: false, error: `HTTP ${response.status}` };
      const data = await response.json() as { data?: Array<{ id?: string }> };
      const models = (data.data ?? []).map((m) => m.id ?? "").filter(Boolean);
      return { reachable: true, model: models.includes(this.config.model) ? this.config.model : models[0] };
    } catch (error) {
      return { reachable: false, error: String(error) };
    }
  }

  async diagnose(context: Record<string, unknown>): Promise<DiagnosisResult> {
    if (!this.config.apiKey) throw new Error("KIMI_API_KEY is not configured");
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
    throw lastError ?? new Error("All Kimi models failed");
  }

  private async _callModel(model: string, context: Record<string, unknown>): Promise<DiagnosisResult> {
    const body = JSON.stringify({
      model, temperature: 0, max_tokens: 1200, stream: true,
      messages: [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: JSON.stringify(context) },
      ],
    });

    const response = await fetch(`${this.config.baseUrl}/v1/chat/completions`, {
      method: "POST",
      signal: AbortSignal.timeout(90_000),
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.config.apiKey}` },
      body,
    });
    if (!response.ok) throw new Error(`Kimi request failed with HTTP ${response.status} (model=${model})`);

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
