import { FAILURE_CLASSIFICATIONS, type DiagnosisResult, type Owner } from "../types.js";
const owners = new Set<Owner>(["LAUNCHFORGE", "INFRA", "USER"]);
const actions = new Set<DiagnosisResult["action"]>(["AUTO_REMEDIATE", "COLLECT_EVIDENCE", "STOP"]);
const MAX_STRING = 4000;
function cleanString(value: unknown, max = MAX_STRING): string { return String(value ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, " ").trim().slice(0, max); }
export function validateDiagnosis(value: unknown): DiagnosisResult {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("AI response must be an object");
  const item = value as Record<string, unknown>;
  const required = ["rootCause","classification","owner","confidence","failureSignature","action","remediationId","reason","evidence"];
  for (const key of required) if (!(key in item)) throw new Error(`AI response is missing ${key}`);
  if (typeof item.rootCause !== "string" || !FAILURE_CLASSIFICATIONS.includes(item.classification as DiagnosisResult["classification"]) ||
      !owners.has(item.owner as Owner) || typeof item.confidence !== "number" || !Number.isFinite(item.confidence) || item.confidence < 0 || item.confidence > 1 ||
      typeof item.failureSignature !== "string" || !actions.has(item.action as DiagnosisResult["action"]) || typeof item.remediationId !== "string" ||
      typeof item.reason !== "string" || !Array.isArray(item.evidence) || item.evidence.some((e) => typeof e !== "string")) {
    throw new Error("AI response does not match the diagnosis schema");
  }
  const CMD_LIKE = /(?:^|\s)(?:rm\s|kill\s|sudo\s|curl\s|wget\s|chmod\s|chown\s|iptables|systemctl\s+(?:stop|disable|restart)|docker\s+(?:rm|stop)|dd\s|mkfs|fdisk|shutdown|reboot|init\s)/i;
  if (CMD_LIKE.test(item.rootCause) || CMD_LIKE.test(item.reason) || CMD_LIKE.test(String(item.remediationId))) {
    throw new Error("AI response contains command-like text and was rejected");
  }
  const evidence = (item.evidence as string[]).map((e) => cleanString(e, 1000)).filter(Boolean).slice(0, 20);
  return {
    rootCause: cleanString(item.rootCause), classification: item.classification as DiagnosisResult["classification"], owner: item.owner as Owner,
    confidence: item.confidence, failureSignature: cleanString(item.failureSignature, 512), action: item.action as DiagnosisResult["action"],
    remediationId: cleanString(item.remediationId, 128).toUpperCase(), reason: cleanString(item.reason), evidence,
  };
}
