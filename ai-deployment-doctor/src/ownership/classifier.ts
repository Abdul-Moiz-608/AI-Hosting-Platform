import type { Finding, OwnershipResult, Owner } from "../types.js";

export function classifyOwnership(findings: Finding[], failure: unknown, suggested?: Owner): OwnershipResult {
  const user = findings.find((item) => item.ownerHint === "USER");
  const infrastructure = findings.find((item) => item.ownerHint === "INFRA");
  const seivus = findings.find((item) => item.ownerHint === "SEIVUS");
  // Static findings from Sevus-generated artifacts outrank a model suggestion;
  // otherwise an INFRA diagnosis could authorize mutation of a bad unit/plan.
  const owner = user ? "USER" : seivus ? "SEIVUS" : suggested ?? (infrastructure ? "INFRA" : "INFRA");
  const evidence = (user ?? seivus ?? infrastructure)?.evidence ?? [String(failure ?? "No failure evidence supplied.")];
  const confidence = user || seivus || infrastructure || suggested ? 0.9 : 0.55;
  const reason = owner === "USER" ? "The evidence points to application-owned configuration or dependency behavior; Sevus must not auto-fix it." : owner === "SEIVUS" ? "The evidence points to generated deployment metadata owned by Sevus." : "The evidence points to server capability, runtime, permission, or network state.";
  return { owner, confidence, reason, evidence: evidence.slice(0, 8) };
}
