export interface BudgetConfig {
  maxAiCalls: number;
  maxAiTokens: number;
  maxRemediationAttempts: number;
  maxAttemptsPerSignature: number;
  maxEvidenceLoops: number;
}

export interface BudgetUsage {
  aiCalls: number;
  aiTokens: number;
  remediationAttempts: number;
  evidenceLoops: number;
  attemptsBySignature: Record<string, number>;
}

const positive = (value: string | undefined, fallback: number): number => {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
};

export function budgetConfigFromEnv(
  env: Record<string, string | undefined> = ((globalThis as typeof globalThis & {
    process?: { env?: Record<string, string | undefined> };
  }).process?.env ?? {})
): BudgetConfig {
  return {
    maxAiCalls: positive(env.MAX_AI_CALLS, 4),
    maxAiTokens: positive(env.MAX_AI_TOKENS, 4_000),
    maxRemediationAttempts: positive(env.MAX_REMEDIATION_ATTEMPTS, 5),
    maxAttemptsPerSignature: positive(env.MAX_ATTEMPTS_PER_SIGNATURE, 2),
    maxEvidenceLoops: positive(env.MAX_EVIDENCE_LOOPS, 6)
  };
}

export class BudgetGuard {
  readonly usage: BudgetUsage = { aiCalls: 0, aiTokens: 0, remediationAttempts: 0, evidenceLoops: 0, attemptsBySignature: {} };
  constructor(readonly config: BudgetConfig = budgetConfigFromEnv()) {}
  /** Budget is per deployment job, never process-lifetime. */
  reset(): void {
    this.usage.aiCalls = 0; this.usage.aiTokens = 0;
    this.usage.remediationAttempts = 0; this.usage.evidenceLoops = 0;
    this.usage.attemptsBySignature = {};
  }
  canCallAi(estimatedTokens = 0): boolean { return this.usage.aiCalls < this.config.maxAiCalls && this.usage.aiTokens + estimatedTokens <= this.config.maxAiTokens; }
  recordAiCall(tokens: number): void { this.usage.aiCalls += 1; this.usage.aiTokens += Math.max(0, Math.floor(tokens)); }
  canRemediate(signature: string): boolean {
    return this.usage.remediationAttempts < this.config.maxRemediationAttempts && (this.usage.attemptsBySignature[signature] ?? 0) < this.config.maxAttemptsPerSignature;
  }
  recordRemediation(signature: string): void { this.usage.remediationAttempts += 1; this.usage.attemptsBySignature[signature] = (this.usage.attemptsBySignature[signature] ?? 0) + 1; }
  canCollectEvidence(): boolean { return this.usage.evidenceLoops < this.config.maxEvidenceLoops; }
  recordEvidenceLoop(): void { this.usage.evidenceLoops += 1; }
}
