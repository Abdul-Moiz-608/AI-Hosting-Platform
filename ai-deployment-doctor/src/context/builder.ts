declare const require: (moduleName: string) => { createHash: (algorithm: string) => { update: (value: string) => { digest: (encoding: string) => string } } };

const { createHash } = require("node:crypto");

const MAX_CONTEXT_CHARS = 48_000;
const MAX_LIST_ITEMS = 100;
const MAX_ITEM_CHARS = 2_000;
const SECRET_KEY = /(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|cookie|auth)/i;
const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----)?/g, "[REDACTED-private-key]"],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]"],
  [/\b(?:sk|gh[pousr]|xox[baprs])[-_][A-Za-z0-9._~-]{8,}/gi, "[REDACTED-token]"],
  [/(https?:\/\/[^/\s:@]+:)[^/\s@]+(@)/gi, "$1[REDACTED]$2"],
  [/\b([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_]*\s*[:=]\s*)([^\s,;]+)/gi, "$1[REDACTED]"]
];

export interface ContextLimits {
  maxChars?: number;
  maxListItems?: number;
  maxItemChars?: number;
}

export interface DeploymentContextInput {
  deploymentJobId: string;
  plan?: unknown;
  statusCallbackUrl?: string;
  serverId?: string | null;
  repository?: Record<string, unknown>;
  detectedStack?: Record<string, unknown>;
  runtimeVersion?: string | null;
  strategy?: string | null;
  currentDeploymentStep?: string | null;
  startCommand?: string | null;
  workingDirectory?: string | null;
  generatedServiceUnit?: string | null;
  environmentPresence?: Record<string, unknown>;
  transferManifest?: unknown[];
  relevantLogs?: string[];
  recentEvents?: unknown[];
  currentFailure?: Record<string, unknown> | string | null;
  previousAttempts?: unknown[];
  previousRemediations?: unknown[];
}

function failureText(failure: unknown): string {
  if (typeof failure === "string") return failure;
  if (Array.isArray(failure)) return JSON.stringify(failure);
  if (!failure || typeof failure !== "object") return String(failure ?? "");
  const item = failure as Record<string, unknown>;
  const nested = item.failureContext && typeof item.failureContext === "object" ? item.failureContext as Record<string, unknown> : item;
  // Only operational evidence participates in diagnosis/signatures. In
  // particular, documented rollback text must not become a false root cause.
  return ["failedStepTitle", "failedCommand", "stdout", "stderr", "output", "note", "actionableFailureReason", "executionError"]
    .map((key) => String(nested[key] ?? ""))
    .join("\n")
    .replace(/Documented rollback:[\s\S]*$/i, "")
    .trim();
}

function scrubString(value: string, maxChars: number): string {
  let result = value;
  for (const [pattern, replacement] of SECRET_PATTERNS) result = result.replace(pattern, replacement);
  return result.length > maxChars ? `${result.slice(0, maxChars)}… [truncated]` : result;
}

export function redactSecrets(value: unknown, limits: ContextLimits = {}): unknown {
  const maxItems = limits.maxListItems ?? MAX_LIST_ITEMS;
  const maxItemChars = limits.maxItemChars ?? MAX_ITEM_CHARS;
  if (typeof value === "string") return scrubString(value, maxItemChars);
  if (Array.isArray(value)) return value.slice(0, maxItems).map((item) => redactSecrets(item, limits));
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return Object.fromEntries(Object.entries(object).slice(0, maxItems).map(([key, item]) => [
      key,
      SECRET_KEY.test(key) ? "[REDACTED]" : redactSecrets(item, limits)
    ]));
  }
  return value;
}

function boundedList(value: unknown, limits: ContextLimits): unknown[] {
  return Array.isArray(value) ? value.slice(0, limits.maxListItems ?? MAX_LIST_ITEMS).map((item) => redactSecrets(item, limits)) : [];
}

export function buildDeploymentContext(input: DeploymentContextInput, limits: ContextLimits = {}): Record<string, unknown> {
  const effective = { maxChars: MAX_CONTEXT_CHARS, maxListItems: MAX_LIST_ITEMS, maxItemChars: MAX_ITEM_CHARS, ...limits };
  const context: Record<string, unknown> = {
    deploymentJobId: input.deploymentJobId,
    serverId: input.serverId ?? null,
    repository: redactSecrets(input.repository ?? {}, effective),
    detectedStack: redactSecrets(input.detectedStack ?? {}, effective),
    runtimeVersion: input.runtimeVersion ?? null,
    strategy: input.strategy ?? null,
    currentDeploymentStep: input.currentDeploymentStep ?? null,
    startCommand: redactSecrets(input.startCommand ?? null, effective),
    workingDirectory: input.workingDirectory ?? null,
    generatedServiceUnit: redactSecrets(input.generatedServiceUnit ?? null, effective),
    environmentPresence: redactSecrets(input.environmentPresence ?? {}, effective),
    transferManifest: boundedList(input.transferManifest, effective),
    relevantLogs: boundedList(input.relevantLogs, effective),
    recentEvents: boundedList(input.recentEvents, effective),
    currentFailure: redactSecrets(input.currentFailure ?? null, effective),
    previousAttempts: boundedList(input.previousAttempts, effective),
    previousRemediations: boundedList(input.previousRemediations, effective),
    plan: redactSecrets(input.plan ?? null, effective)
  };
  let json = JSON.stringify(context);
  if (json.length > effective.maxChars) {
    const compact: Record<string, unknown> = { ...context, relevantLogs: [], recentEvents: [], transferManifest: [], previousAttempts: [], previousRemediations: [], plan: null };
    json = JSON.stringify(compact);
    if (json.length > effective.maxChars) {
      compact.generatedServiceUnit = typeof compact.generatedServiceUnit === "string" ? compact.generatedServiceUnit.slice(0, 8_000) : compact.generatedServiceUnit;
      compact.currentFailure = typeof compact.currentFailure === "string" ? compact.currentFailure.slice(0, 4_000) : compact.currentFailure;
      json = JSON.stringify(compact);
    }
    if (json.length > effective.maxChars) {
      for (const key of ["generatedServiceUnit", "currentFailure", "startCommand", "workingDirectory"]) {
        if (typeof compact[key] === "string") compact[key] = (compact[key] as string).slice(0, 1_000);
      }
      json = JSON.stringify(compact);
    }
    if (json.length <= effective.maxChars) return { ...compact, _bounded: true, _contextChars: json.length };
    const minimal: Record<string, unknown> = {
      deploymentJobId: input.deploymentJobId,
      serverId: input.serverId ?? null,
      currentDeploymentStep: input.currentDeploymentStep ?? null,
      strategy: input.strategy ?? null,
      currentFailure: scrubString(String(input.currentFailure ?? ""), Math.min(1_000, effective.maxChars)),
      _bounded: true
    };
    json = JSON.stringify(minimal);
    return { ...minimal, _contextChars: Math.min(json.length, effective.maxChars) };
  }
  return { ...context, _bounded: false, _contextChars: json.length };
}

export function failureSignature(failure: unknown): string {
  const normalized = scrubString(failureText(failure), 4_000)
    .toLowerCase().replace(/[0-9a-f]{8,}/g, "<id>").replace(/\d+/g, "<n>").replace(/\s+/g, " ").trim();
  return createHash("sha256").update(normalized).digest("hex").slice(0, 24);
}

export const contextLimits = { MAX_CONTEXT_CHARS, MAX_LIST_ITEMS, MAX_ITEM_CHARS };
