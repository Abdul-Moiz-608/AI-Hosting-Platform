import type { AuditResult, Finding } from "../types.js";

const finding = (type: string, severity: string, component: string, evidence: string[], ownerHint?: Finding["ownerHint"]): Finding => ({ type, severity, component, evidence, ...(ownerHint ? { ownerHint } : {}) });

export function auditDeployment(input: Record<string, unknown>): AuditResult {
  const plan = (input.plan ?? {}) as Record<string, any>;
  const detection = (plan.detection ?? input.detectedStack ?? {}) as Record<string, any>;
  const resources = (plan.resources ?? {}) as Record<string, any>;
  const requestedStrategy = String(input.strategy ?? "").trim().toUpperCase();
  const plannedStrategy = String(resources.strategy ?? plan.strategy?.strategy ?? "").trim().toUpperCase();
  const artifacts = Array.isArray(plan.artifacts) ? plan.artifacts : [];
  const findings: Finding[] = [];
  if (requestedStrategy && plannedStrategy && requestedStrategy !== plannedStrategy) {
    findings.push(finding("STRATEGY_MISMATCH", "HIGH", "deployment-strategy", [
      `Requested strategy is ${requestedStrategy}; the plan is ${plannedStrategy}. Rebuild the plan before execution.`,
    ], "LAUNCHFORGE"));
  }
  if (!input.plan) findings.push(finding("MISSING_PLAN", "HIGH", "deployment-plan", ["No Python-generated deployment plan was supplied."], "LAUNCHFORGE"));
  if (plan.valid === false || (Array.isArray(plan.errors) && plan.errors.length)) findings.push(finding("INVALID_PLAN", "HIGH", "deployment-plan", [...(plan.errors ?? []).slice(0, 5)], "LAUNCHFORGE"));
  if (!resources.deployment_path || !resources.release_directory) findings.push(finding("MISSING_WORKING_DIRECTORY", "HIGH", "working-directory", ["deployment_path/release_directory is absent from the plan."], "LAUNCHFORGE"));
  if (resources.release_directory && !String(resources.release_directory).startsWith("/")) findings.push(finding("INVALID_WORKING_DIRECTORY", "HIGH", "working-directory", [String(resources.release_directory)], "LAUNCHFORGE"));
  const generatedStart = artifacts.map((artifact) => String(artifact.content ?? "").match(/^ExecStart\s*=\s*(.+)$/mi)?.[1] ?? String(artifact.content ?? "").match(/^CMD\s+(.+)$/mi)?.[1] ?? "").find(Boolean) ?? "";
  const start = String(input.startCommand ?? resources.start_command ?? detection.start_cmd ?? generatedStart).trim();
  if (!start) findings.push(finding("MISSING_START_COMMAND", "HIGH", "start-command", ["No start command was detected or generated."], "USER"));
  const unit = String(input.generatedServiceUnit ?? artifacts.find((a) => String(a.kind).includes("SYSTEMD"))?.content ?? "");
  if (unit && /ExecStart\s*=\s*$/mi.test(unit)) findings.push(finding("INVALID_EXEC_START", "HIGH", "systemd-unit", ["The generated unit has an empty ExecStart."], "LAUNCHFORGE"));
  if (unit && /WorkingDirectory\s*=\s*[^/\s]/mi.test(unit)) findings.push(finding("INVALID_WORKING_DIRECTORY", "HIGH", "systemd-unit", ["WorkingDirectory is not an absolute path."], "LAUNCHFORGE"));
  for (const artifact of artifacts) {
    if (artifact.validation?.valid === false || artifact.status === "FAILED") findings.push(finding("INVALID_DEPLOYMENT_ARTIFACT", "HIGH", String(artifact.kind ?? "artifact"), [...(artifact.validation?.errors ?? []), artifact.note ?? "Artifact validation failed"].slice(0, 5), "LAUNCHFORGE"));
  }
  if (!detection.runtime || ["unknown", "none", ""].includes(String(detection.runtime).toLowerCase())) findings.push(finding("MISSING_RUNTIME", "HIGH", "runtime", ["Runtime detection is missing or unknown."], "INFRA"));
  // Package-manager intelligence: a known runtime always has a sensible
  // default manager (node->npm, python->pip, php->composer, ...), and the
  // Python side detects lockfiles in subdirectories + ensures/falls back.
  // An undetected manager is therefore never a finding and never escalates.
  const runtimeName = String(detection.runtime ?? "").toLowerCase();
  const defaultManager: Record<string, string> = { node: "npm", "node.js": "npm", python: "pip", php: "composer", ruby: "bundler", java: "maven", go: "go", rust: "cargo", ".net": "dotnet" };
  if (["missing", "unknown", ""].includes(String(detection.package_manager ?? "").toLowerCase()) && defaultManager[runtimeName]) {
    detection.package_manager = defaultManager[runtimeName];
  }
  const manifest = Array.isArray(input.transferManifest) ? input.transferManifest : [];
  if (manifest.length === 0 && input.transferManifest !== undefined) findings.push(finding("EMPTY_TRANSFER_MANIFEST", "HIGH", "transfer", ["No files are present in the transfer manifest."], "LAUNCHFORGE"));
  return { clean: findings.length === 0, findings };
}
