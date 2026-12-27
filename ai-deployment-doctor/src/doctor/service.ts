import { buildDeploymentContext, failureSignature, type DeploymentContextInput } from "../context/builder.js";
import { BudgetGuard } from "../budget/guard.js";
import { auditDeployment } from "../audit/pre-deployment.js";
import { AuditTrail } from "../audit/trail.js";
import { lookupKnownFailure, rootCauseLines } from "../knowledge-base/index.js";
import { KnowledgeBase } from "../knowledge-base/learning.js";
import { classifyOwnership } from "../ownership/classifier.js";
import { APPROVED_REMEDIATIONS, evaluatePolicy } from "../policy/gate.js";
import { DoctorLlmClient } from "../diagnosis/kimi-client.js";
import { HttpDoctorExecutor, UnavailableDoctorExecutor } from "../integration/executor.js";
import { executeRegisteredRemediation } from "../remediation/registry.js";
import { getRemediation } from "../remediation/registry.js";
import { createExplainabilityReport } from "./report.js";
import type { DiagnosisResult, DoctorExecutor, DoctorMode, DoctorOutcome, DoctorResult, DoctorStatus, EvidenceBundle, ValidationResult } from "../types.js";

export interface DoctorRequest extends DeploymentContextInput {
  state?: string;
  approved?: boolean;
  deploymentRunId?: string;
  publicUrl?: string | null;
  executorBaseUrl?: string;
  resultCallbackUrl?: string;
  statusCallbackUrl?: string;
  doctorMode?: DoctorMode;
  failedStepId?: string | null;
}
export type StatusSink = (status: DoctorStatus, detail?: string, deploymentRunId?: string) => Promise<void> | void;

export class DoctorService {
  constructor(
    private readonly llm = new DoctorLlmClient(),
    private readonly budget = new BudgetGuard(),
    private readonly knowledgeBase = new KnowledgeBase(),
    private readonly defaultExecutor?: DoctorExecutor,
  ) {}

  async run(request: DoctorRequest, sink: StatusSink = () => {}): Promise<DoctorResult> {
    this.budget.reset(); // per-job budget; never process-lifetime
    const notify = async (status: DoctorStatus, detail?: string, deploymentRunId?: string) => { await sink(status, detail, deploymentRunId); };
    const context = buildDeploymentContext(request);
    context.budget = this.budget.config;
    const trail = new AuditTrail(request);
    const evidence: EvidenceBundle[] = [];
    // Preserve whether a manifest was supplied; the bounded context normalizes
    // absent lists to [], which must not become a false LaunchForge artifact finding.
    const audit = auditDeployment({ ...context, transferManifest: request.transferManifest, plan: (request.plan ?? undefined) as Record<string, unknown> | undefined });
    // Deterministic mode (no LLM key) is fully capable for known
    // signatures; the mode is reported honestly and never escalates alone.
    const mode = this.llm.mode();
    let fallbackReason: string | undefined;
    const currentMode = (): DoctorMode => ({ ...mode, ...(fallbackReason ? { fallbackReason } : {}) });
    trail.record("doctor.started", "STARTED", { result: mode.mode, data: { provider: mode.provider, model: mode.model } });
    await notify("STARTED", mode.mode === "deterministic"
      ? "AI Doctor started in deterministic mode (no LLM key configured; known-signature diagnosis and approved fixes still apply)."
      : `AI Doctor started in LLM mode via ${mode.provider} (${mode.model}).`);
    trail.record("context.built", "CONTEXT_BUILT");
    await notify("CONTEXT_BUILT");
    trail.record("audit.started", "AUDITING");
    await notify("AUDITING");
    trail.record("audit.completed", "AUDITING", { result: audit.clean ? "CLEAN" : "FINDINGS" });

    const finish = async (result: DoctorResult, outcome: DoctorOutcome, nextAction?: string): Promise<DoctorResult> => {
      const diagnosis = result.diagnosis;
      if (result.failureSignature && diagnosis) this.knowledgeBase.record({
        failureSignature: result.failureSignature, rootCause: diagnosis.rootCause, owner: diagnosis.owner,
        confidence: diagnosis.confidence, remediationId: diagnosis.remediationId, evidence,
        verification: result.verification, outcome,
      });
      trail.record(outcome === "ESCALATED" ? "doctor.escalated" : "doctor.completed", outcome, {
        failureSignature: result.failureSignature, owner: result.ownership?.owner, confidence: result.diagnosis?.confidence,
        decision: result.policy?.decision, remediationId: result.remediationId, result: outcome,
      });
      await notify(outcome === "ESCALATED" ? "ESCALATED" : outcome === "ROLLED_BACK" ? "ROLLED_BACK" : outcome === "SUCCESS" ? "COMPLETED" : outcome === "USER_ACTION_REQUIRED" ? "USER_ACTION_REQUIRED" : "FAILED", nextAction);
      result.outcome = outcome;
      result.evidence = evidence;
      result.auditTrail = trail.events;
      result.mode = currentMode();
      result.report = createExplainabilityReport({ outcome, diagnosis: result.diagnosis, owner: result.ownership?.owner, evidence, verification: result.verification, changed: result.remediationId ? [result.remediationId] : [], nextAction, failure: result.error, mode: result.mode });
      return result;
    };

    if (audit.clean && !request.approved) {
      await notify("CLEAN");
      const policy = { decision: "CONTINUE_EXISTING_DEPLOYMENT" as const, allowed: true, reason: "Pre-deployment audit found no issues." };
      trail.record("policy.decision", "POLICY_DECISION", { decision: policy.decision, result: "allowed" });
      await notify("WAITING_FOR_NEXT_STEP", policy.decision);
      return { deploymentJobId: request.deploymentJobId, status: "WAITING_FOR_NEXT_STEP", context, audit, policy, auditTrail: trail.events, mode: currentMode() };
    }

    const executor = this.defaultExecutor ?? (request.executorBaseUrl ? new HttpDoctorExecutor(request.executorBaseUrl) : new UnavailableDoctorExecutor());
    const planResources = ((request.plan as { resources?: { service_name?: unknown } } | undefined)?.resources) ?? {};
    const controlRequest = { ...request, ...context, deploymentRunId: request.deploymentRunId,
      serviceName: typeof planResources.service_name === "string" ? planResources.service_name : undefined };
    const failure = request.currentFailure ?? audit.findings;
    // Recovery starts with the generated-artifact/evidence contract. The old
    // flow classified run.error before asking Python for the failed step, so a
    // rollback sentence could masquerade as a port diagnosis.
    if (request.approved && request.currentFailure && typeof request.currentFailure === "object") {
      await notify("COLLECTING_EVIDENCE");
      if (!this.budget.canCollectEvidence()) {
        return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, failureSignature: failureSignature(failure), error: "Evidence-loop budget exhausted before failure classification." }, "ESCALATED", "The evidence budget is exhausted; inspect the last execution event and retry after the budget resets.");
      }
      this.budget.recordEvidenceLoop();
      try {
        evidence.push(await executor.collectEvidence(controlRequest));
        trail.record("evidence.collected", "COLLECTING_EVIDENCE", { result: "FAILURE_CONTEXT" });
      } catch (error) {
        evidence.push({ bounded: false, failedCommandReference: "EVIDENCE_COLLECTION_FAILED", stderrTail: String(error) });
        trail.record("evidence.collection_failed", "COLLECTING_EVIDENCE", { result: String(error) });
      }
    }
    const diagnosisFailure = evidence.length
      ? { reportedFailure: failure, failureContext: failure, collectedEvidence: evidence[0] }
      : failure;
    let diagnosis: DiagnosisResult | undefined;
    // Deterministic-first diagnosis: known signatures are classified and
    // fixed without any LLM. The LLM (Groq/Kimi, when configured) is only
    // consulted for unknown failures, and an absent/invalid/unreachable
    // LLM falls back to a deterministic unknown diagnosis with the full
    // evidence report - it never escalates by itself.
    const diagnose = async (failureForDiagnosis: unknown): Promise<DiagnosisResult> => {
      const known = lookupKnownFailure(failureForDiagnosis);
      if (known) {
        await notify("KNOWN_ISSUE", known.category);
        trail.record("kb.match", "KNOWN_ISSUE", { failureSignature: known.signature, remediationId: known.remediationId, result: known.category });
        const lines = rootCauseLines(failureForDiagnosis);
        return {
          rootCause: known.rootCause ?? known.category,
          classification: known.classification, owner: known.owner,
          confidence: known.confidence ?? 0.86, failureSignature: known.signature,
          action: known.safe ? "AUTO_REMEDIATE" : "STOP",
          remediationId: known.remediationId, reason: known.reason,
          evidence: lines.length ? lines : audit.findings.flatMap((f) => f.evidence).slice(0, 10),
          nextAction: known.nextAction,
        };
      }
      if (this.llm.configured && this.budget.canCallAi(1_000)) {
        await notify("DIAGNOSING", `Unknown failure; asking ${mode.provider} (${mode.model}) for a diagnosis.`);
        const reachability = await this.llm.verifyReachability();
        if (!reachability.reachable) {
          fallbackReason = reachability.error ?? `${mode.provider} API is not reachable`;
          trail.record("diagnosis.llm_unavailable", "DIAGNOSING", { result: fallbackReason });
        } else {
          try {
            const llmDiagnosis = await this.llm.diagnose({
              ...context, currentFailure: failureForDiagnosis, collectedEvidence: evidence,
              approvedRemediations: APPROVED_REMEDIATIONS,
              failureSignature: failureSignature(failureForDiagnosis),
            });
            this.budget.recordAiCall(1_000);
            trail.record("diagnosis.completed", "DIAGNOSING", {
              failureSignature: llmDiagnosis.failureSignature, owner: llmDiagnosis.owner,
              confidence: llmDiagnosis.confidence, remediationId: llmDiagnosis.remediationId,
            });
            return llmDiagnosis;
          } catch (error) {
            fallbackReason = `${mode.provider} diagnosis failed: ${String(error)}`;
            trail.record("diagnosis.llm_unavailable", "DIAGNOSING", { result: fallbackReason });
          }
        }
      } else if (this.llm.configured) {
        fallbackReason = "AI call budget exhausted; deterministic diagnosis used";
        trail.record("diagnosis.llm_unavailable", "DIAGNOSING", { result: fallbackReason });
      }
      // Deterministic unknown: no approved fix matches this signature yet.
      // Escalation (if any) happens only after this full report, with the
      // exact evidence lines - never merely for a missing LLM key.
      const lines = rootCauseLines(failureForDiagnosis);
      const llmNote = mode.mode === "deterministic"
        ? "No LLM key is configured, so only known signatures can be auto-fixed; " +
          "setting GROQ_API_KEY (or KIMI_API_KEY) optionally enables LLM diagnosis for unknown failures."
        : `LLM diagnosis was unavailable (${fallbackReason}); deterministic diagnosis was used.`;
      return {
        rootCause: lines[lines.length - 1] ??
          "No known failure signature matched the collected evidence.",
        classification: "UNKNOWN", owner: "INFRA", confidence: 0.3,
        failureSignature: failureSignature(failureForDiagnosis),
        action: "COLLECT_EVIDENCE", remediationId: "COLLECT_STARTUP_EVIDENCE",
        reason: `Deterministic diagnosis: no approved remediation matches this signature. ${llmNote}`,
        evidence: lines,
        nextAction: "AI Doctor collected the evidence above; no approved automatic fix matched yet. Retry deployment to re-run diagnosis with fresh evidence, or share this report with support.",
      };
    };
    if (!audit.clean || request.currentFailure) {
      diagnosis = await diagnose(diagnosisFailure);
    }

    const ownership = diagnosis ? classifyOwnership(audit.findings, failure, diagnosis.owner) : undefined;
    const policy = audit.clean && request.approved && !request.currentFailure
      ? { decision: "CONTINUE_EXISTING_DEPLOYMENT" as const, allowed: true, reason: "Gate 1 approval is present and the pre-deployment audit is clean." }
      : evaluatePolicy(diagnosis, ownership, this.budget, request.state);
    trail.record("ownership.classified", "POLICY_DECISION", { owner: ownership?.owner, confidence: ownership?.confidence });
    trail.record("policy.decision", "POLICY_DECISION", { decision: policy.decision, result: policy.allowed ? "allowed" : "blocked" });
    await notify("POLICY_DECISION", policy.decision);
    if (!request.approved) {
      await notify("WAITING_FOR_NEXT_STEP", policy.decision);
      return { deploymentJobId: request.deploymentJobId, status: "WAITING_FOR_NEXT_STEP", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId, auditTrail: trail.events, mode: currentMode() };
    }
    if (!policy.allowed) {
      const userOwned = ownership?.owner === "USER";
      const nextAction = diagnosis?.nextAction ??
        (userOwned ? "Update the application configuration or dependency and retry the deployment." : policy.reason);
      return finish({
        deploymentJobId: request.deploymentJobId,
        status: userOwned ? "USER_ACTION_REQUIRED" : "ESCALATED",
        context, audit, diagnosis, ownership, policy,
        failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId,
        error: diagnosis ? `${diagnosis.rootCause} ${policy.reason}` : policy.reason,
      }, userOwned ? "USER_ACTION_REQUIRED" : "ESCALATED", nextAction);
    }

    await notify("PRE_VALIDATING");
    const pre = await executor.preValidate(controlRequest);
    trail.record("prevalidate.completed", "PRE_VALIDATING", { result: pre.passed ? "PASS" : "FAIL" });
    if (!pre.passed) {
      await notify("COLLECTING_EVIDENCE");
      if (!this.budget.canCollectEvidence()) return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, error: "Evidence-loop budget exhausted." }, "ESCALATED", "Pre-validation failed and the evidence-loop budget is exhausted.");
      this.budget.recordEvidenceLoop();
      evidence.push(await executor.collectEvidence(controlRequest));
      trail.record("evidence.collected", "COLLECTING_EVIDENCE", { result: "PRE_VALIDATION_FAILED" });
      const preOwner = pre.owner === "USER" ? "USER_ACTION_REQUIRED" as const : "ESCALATED" as const;
      return finish({ deploymentJobId: request.deploymentJobId, status: preOwner, context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, error: pre.summary }, preOwner, pre.owner === "USER" ? "Supply the missing application environment values, then retry." : pre.summary);
    }

    if (diagnosis && policy.decision === "AUTO_REMEDIATE_CANDIDATE") {
      // Continuous health verification loop (spec requirement #7): repeat
      // Fresh Evidence → Diagnose → Remediate → Verify until no confirmed
      // blockers remain or the budget is exhausted.
      const MAX_VERIFICATION_CYCLES = 3;
      let verificationCycle = 0;
      let allBlockersResolved = false;

      while (!allBlockersResolved && verificationCycle < MAX_VERIFICATION_CYCLES) {
        verificationCycle++;
        await notify("REMEDIATING", diagnosis.remediationId, `verification-cycle-${verificationCycle}`);
        if (!this.budget.canRemediate(diagnosis.failureSignature)) return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis.failureSignature, remediationId: diagnosis.remediationId, error: "Remediation budget exhausted." }, "ESCALATED", "Remediation budget exhausted.");
        this.budget.recordRemediation(diagnosis.failureSignature);
        trail.record("remediation.started", "REMEDIATING", { failureSignature: diagnosis.failureSignature, remediationId: diagnosis.remediationId, cycle: verificationCycle });
        const remediation = await executeRegisteredRemediation(diagnosis.remediationId, controlRequest, executor, diagnosis.owner, Boolean(request.approved), diagnosis.classification);
        if (remediation.freshEvidence) evidence.push(remediation.freshEvidence);
        trail.record("remediation.completed", "REMEDIATING", { failureSignature: diagnosis.failureSignature, remediationId: diagnosis.remediationId, result: remediation.operation.succeeded && remediation.postcondition.passed ? "SUCCESS" : "FAILED", cycle: verificationCycle });
        if (!remediation.operation.succeeded || !remediation.postcondition.passed) return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis.failureSignature, remediationId: diagnosis.remediationId, error: remediation.postcondition.summary }, "ESCALATED", remediation.postcondition.summary);

        await notify("POST_VALIDATING");
        trail.record("verification.completed", "POST_VALIDATING", { result: "PASS", cycle: verificationCycle });
        if (getRemediation(diagnosis.remediationId)?.kind === "evidence") {
          return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis.failureSignature, remediationId: diagnosis.remediationId, error: `Read-only evidence was collected; no approved mutating fix applies. Root cause: ${diagnosis.rootCause}` }, "ESCALATED", diagnosis.nextAction ?? "Review the expanded evidence and apply a specific approved fix before retrying.");
        }

        // Verify the specific blocker is resolved after remediation.
        // Pre-deployment tool/package-manager fixes cannot pass a service
        // health check (nothing is deployed yet); their postcondition
        // (--version / pre-validate) is the verification, and the resumed
        // deployment verifies health for real.
        const preDeployFix = ["ENSURE_PACKAGE_MANAGER", "INSTALL_SYSTEM_TOOL"].includes(diagnosis.remediationId);
        const postRemediationVerification = preDeployFix
          ? { passed: true, summary: "Pre-deployment fix verified by postcondition; health verified after resume." }
          : await executor.healthCheck(controlRequest);
        trail.record("post_remediation.verify", "POST_VALIDATING", { result: postRemediationVerification.passed ? "RESOLVED" : "BLOCKER_REMAINING", cycle: verificationCycle });
        if (postRemediationVerification.passed) {
          allBlockersResolved = true;
        } else if (verificationCycle < MAX_VERIFICATION_CYCLES) {
          // Re-collect fresh evidence and re-diagnose for the next cycle.
          await notify("COLLECTING_EVIDENCE", `Re-collecting evidence for verification cycle ${verificationCycle + 1}`);
          if (this.budget.canCollectEvidence()) {
            this.budget.recordEvidenceLoop();
            evidence.length = 0;
            evidence.push(await executor.collectEvidence(controlRequest));
            trail.record("evidence.collected", "COLLECTING_EVIDENCE", { result: `VERIFICATION_CYCLE_${verificationCycle}` });
            // Re-diagnose with fresh evidence (deterministic-first; no LLM
            // is required for a known signature to be fixed next cycle).
            const previousRemediation = diagnosis.remediationId;
            diagnosis = await diagnose({ reportedFailure: failure, collectedEvidence: evidence[0] });
            trail.record("diagnosis.completed", "DIAGNOSING", { failureSignature: diagnosis.failureSignature, owner: diagnosis.owner, confidence: diagnosis.confidence, cycle: verificationCycle });
            if (diagnosis.action !== "AUTO_REMEDIATE" || diagnosis.owner === "USER" ||
                diagnosis.remediationId === previousRemediation) {
              // No new approved fix to try: stop and report with evidence.
              break;
            }
          } else {
            break; // Evidence budget exhausted, stop loop.
          }
        }
      }

      if (!allBlockersResolved) {
        return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId, error: `Health verification failed after ${verificationCycle} cycle(s). Root cause: ${diagnosis?.rootCause ?? "unknown"}` }, "ESCALATED", diagnosis?.nextAction ?? `Remediation was applied but health verification did not pass after ${verificationCycle} attempt(s). Manual inspection required.`);
      }
    }

    await notify("DEPLOYMENT_RESUMED");
    // Pass the failed step ID for step-level resume (spec requirement #8).
    const failedStepId = evidence[0]?.failedStepId ?? evidence[0]?.failedStepId ?? undefined;
    controlRequest.failedStepId = failedStepId;
    let deployment = await executor.resumeDeployment(controlRequest);
    // Python creates the run in this call. Carry its ID on every subsequent
    // callback so the API can append doctor activity to that run's log.
    controlRequest.deploymentRunId = deployment.deploymentRunId;
    await notify("DEPLOYMENT_RESUMED", "The approved deployment run has started.", deployment.deploymentRunId);
    trail.record("deployment.resumed", "DEPLOYMENT_RESUMED", { result: deployment.succeeded ? "STARTED" : "FAILED" });
    if (!deployment.succeeded) {
      await notify("COLLECTING_EVIDENCE");
      if (this.budget.canCollectEvidence()) {
        this.budget.recordEvidenceLoop();
        evidence.push(await executor.collectEvidence({ ...controlRequest, deploymentRunId: deployment.deploymentRunId }));
        trail.record("evidence.collected", "COLLECTING_EVIDENCE", { result: "DEPLOYMENT_FAILED" });
      }
      // One bounded recovery cycle: restart the plan-owned service, verify it,
      // then ask the existing executor for one fresh deployment attempt. There is
      // no recursive retry; BudgetGuard is the hard stop.
      const recoverySignature = diagnosis?.failureSignature ?? failureSignature(deployment.summary);
      if (ownership?.owner !== "USER" && this.budget.canRemediate(recoverySignature)) {
        this.budget.recordRemediation(recoverySignature);
        await notify("RECOVERING", "Restarting the plan-owned service before one bounded retry.");
        const restarted = await executor.restart(controlRequest);
        const recovered = restarted.succeeded ? await executor.healthCheck(controlRequest) : { passed: false, summary: restarted.summary };
        trail.record("recovery.completed", "RECOVERING", { result: recovered.passed ? "HEALTHY" : "UNHEALTHY" });
        if (recovered.passed) {
          await notify("DEPLOYMENT_RESUMED", "Retrying the existing deployment job after recovery.", deployment.deploymentRunId);
          deployment = await executor.resumeDeployment(controlRequest);
        }
      }
      if (deployment.succeeded) {
        await notify("CANARY_CHECK");
      } else {
        return finish({ deploymentJobId: request.deploymentJobId, status: "FAILED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature ?? recoverySignature, remediationId: diagnosis?.remediationId, error: deployment.summary }, "FAILED", "Review the bounded evidence and retry after the underlying issue is fixed.");
      }
    }

    await notify("CANARY_CHECK");
    const canary = await executor.canaryCheck({ ...controlRequest, deploymentRunId: deployment.deploymentRunId });
    trail.record("canary.completed", "CANARY_CHECK", { result: canary.passed ? "PASS" : "FAIL", data: canary.limitation ? { limitation: canary.limitation } : undefined });
    if (!canary.passed) {
      await notify("RECOVERING");
      evidence.push(await executor.collectEvidence({ ...controlRequest, deploymentRunId: deployment.deploymentRunId }));
      const rollback = await executor.rollback({ ...controlRequest, deploymentRunId: deployment.deploymentRunId });
      trail.record("rollback.started", "RECOVERING", { result: rollback.succeeded ? "STARTED" : "UNAVAILABLE" });
      if (rollback.succeeded) {
        const verification = await executor.healthCheck({ ...controlRequest, deploymentRunId: deployment.deploymentRunId });
        trail.record("rollback.completed", "ROLLED_BACK", { result: verification.passed ? "VERIFIED" : "FAILED" });
        return finish({ deploymentJobId: request.deploymentJobId, status: "ROLLED_BACK", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId, verification, limitation: canary.limitation, error: canary.summary }, "ROLLED_BACK", "The previous known-good deployment was restored; inspect the report before retrying.");
      }
      return finish({ deploymentJobId: request.deploymentJobId, status: "ESCALATED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, error: canary.summary, limitation: canary.limitation }, "ESCALATED", "Canary failed and no reliable previous known-good deployment was available for rollback.");
    }

    await notify("PROMOTING");
    const promotion = await executor.promote({ ...controlRequest, deploymentRunId: deployment.deploymentRunId });
    const verification = await executor.healthCheck({ ...controlRequest, deploymentRunId: deployment.deploymentRunId });
    trail.record("verification.completed", "VERIFIED", { result: verification.passed ? "PASS" : "FAIL" });
    if (!promotion.succeeded || !verification.passed) return finish({ deploymentJobId: request.deploymentJobId, status: "FAILED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId, verification, error: promotion.summary || verification.summary }, "FAILED", "The deployment did not pass final verification.");
    return finish({ deploymentJobId: request.deploymentJobId, status: "VERIFIED", context, audit, diagnosis, ownership, policy, failureSignature: diagnosis?.failureSignature, remediationId: diagnosis?.remediationId, verification }, "SUCCESS", "Deployment verified: process, service, port, and live URL checks passed.");
  }
}
