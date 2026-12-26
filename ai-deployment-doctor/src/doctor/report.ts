import type { DiagnosisResult, DoctorMode, DoctorOutcome, EvidenceBundle, ExplainabilityReport, Owner, ValidationResult } from "../types.js";

export function createExplainabilityReport(input: {
  outcome: DoctorOutcome; diagnosis?: DiagnosisResult; owner?: Owner | string; evidence?: EvidenceBundle[];
  changed?: string[]; verification?: ValidationResult; nextAction?: string; failure?: string;
  mode?: DoctorMode;
}): ExplainabilityReport {
  const diagnosis = input.diagnosis;
  const evidence = (input.evidence ?? []).flatMap((bundle) => Object.entries(bundle).flatMap(([key, value]) => {
    if (typeof value === "string" && value) return [`${key}: ${value}`];
    if (Array.isArray(value)) return value.slice(0, 3).map((item) => `${key}: ${String(item)}`);
    return [];
  })).slice(0, 12);
  const owner = input.owner ?? diagnosis?.owner ?? "UNKNOWN";
  const verificationResult = input.verification?.summary ?? "No final verification was completed.";
  return {
    outcome: input.outcome,
    whatHappened: input.failure ? `The deployment flow stopped on: ${input.failure}` : "The deployment doctor completed its bounded checks.",
    rootCause: diagnosis?.rootCause ?? "No root cause was established.",
    owner: String(owner), evidence, changed: (input.changed ?? []).slice(0, 10),
    whyChanged: diagnosis?.reason ?? "No automatic change was authorized.",
    verificationResult, nextAction: input.nextAction ?? (input.outcome === "SUCCESS" ? "No action required." : "Review the evidence and follow the requested action."),
    mode: input.mode,
  };
}
