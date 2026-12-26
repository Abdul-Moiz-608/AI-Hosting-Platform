import type { Finding, OwnershipResult, Owner } from "../types.js";

export function classifyOwnership(findings: Finding[], failure: unknown, suggested?: Owner): OwnershipResult {
  const user = findings.find((item) => item.ownerHint === "USER");
  const infrastructure = findings.find((item) => item.ownerHint === "INFRA");
  const launchforge = findings.find((item) => item.ownerHint === "LAUNCHFORGE");
  // Static findings from LaunchForge-generated artifacts outrank a model suggestion;
  // otherwise an INFRA diagnosis could authorize mutation of a bad unit/plan.
  const owner = user ? "USER" : launchforge ? "LAUNCHFORGE" : suggested ?? (infrastructure ? "INFRA" : "INFRA");
  const evidence = (user ?? launchforge ?? infrastructure)?.evidence ??
    [typeof failure === "string" ? failure : JSON.stringify(failure ?? "No failure evidence supplied.").slice(0, 1000)];
  const confidence = user || launchforge || infrastructure || suggested ? 0.9 : 0.55;
  const reason = owner === "USER" ? "The evidence points to application-owned configuration or dependency behavior; LaunchForge must not auto-fix it." : owner === "LAUNCHFORGE" ? "The evidence points to generated deployment metadata owned by LaunchForge." : "The evidence points to server capability, runtime, permission, or network state.";
  return { owner, confidence, reason, evidence: evidence.slice(0, 8) };
}
