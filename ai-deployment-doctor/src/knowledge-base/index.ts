import { failureSignature } from "../context/builder.js";
import type { FailureClassification } from "../types.js";
import { lookupRunbook } from "./runbooks.js";

export function humanizeFailure(failure: unknown): string {
  // Findings arrays / structured objects must never reach the user as raw JSON.
  if (Array.isArray(failure)) {
    return failure.map((f: any) => {
      if (f && typeof f === "object" && f.type) {
        const ev = Array.isArray(f.evidence) ? f.evidence.filter((e: any) => e && e !== "unknown").join("; ") : "";
        return `${String(f.type).replace(/_/g, " ").toLowerCase()}: ${ev || "detected during pre-deployment audit; AI Doctor will fix it automatically."}`;
      }
      return humanizeFailure(f);
    }).join("\n");
  }
  if (failure && typeof failure === "object") {
    const o: any = failure;
    if (o.type && o.component) return humanizeFailure([o]);
    const msg = o.message ?? o.error ?? o.summary ?? o.rootCause;
    if (typeof msg === "string" && msg) return msg;
  }
  return "";
}

function diagnosticText(failure: unknown): string {
  const human = humanizeFailure(failure);
  if (human) return human;
  if (typeof failure === "string") return failure;
  try {
    const s = JSON.stringify(failure ?? "") ?? "";
    return s.replace(/Documented rollback:[\s\S]*$/i, "").slice(0, 20000);
  } catch { return String(failure); }
}

export interface KnownIssue {
  category: string;
  signature: string;
  remediationId: string;
  owner: "LAUNCHFORGE" | "INFRA" | "USER";
  /** True when the remediation may run automatically (mutating or wait). */
  safe: boolean;
  reason: string;
  classification: FailureClassification;
  runbookId?: string;
  /** Human root-cause sentence for the report/UI. */
  rootCause?: string;
  /** Exact action when no approved fix applies or fixes are exhausted. */
  nextAction?: string;
  confidence?: number;
}

interface Rule {
  category: string;
  pattern: RegExp;
  remediationId: string;
  owner: KnownIssue["owner"];
  safe: boolean;
  reason: string;
  classification: FailureClassification;
  rootCause?: string;
  nextAction?: string;
  confidence?: number;
}

const KNOWN_TOOLS = ["caddy", "nginx", "git", "curl", "tar", "node", "npm", "python3", "python",
  "pip3", "pip", "java", "go", "php", "ruby", "bundle", "dotnet", "cargo", "mvn", "gradle", "composer",
  "pnpm", "yarn", "bun", "corepack", "poetry", "pipenv", "uv"];

/**
 * Deterministic known-signature KB, mirroring app/command_policy.py.
 * Ordered most-specific first: a journal root cause (203/EXEC, module not
 * found, traceback) always outranks the generic "failed to start" wrapper.
 * Every remediationId is an approved ID; the Doctor never invents shell.
 * User-code causes are owner=USER with safe=false, so policy stops them.
 */
const rules: Rule[] = [
  { category: "execstart unexpanded port placeholder", pattern: /invalid listener address[^\n]*\$(PORT|HOST)\b|ExecStart[^\n]*(?:[^\s=]\$(PORT|HOST)\b|=\$(PORT|HOST)\b)|(?:invalid|not a valid|unexpanded)[^\n]*\$(PORT|HOST)\b/i, remediationId: "NORMALIZE_UNIT_PLACEHOLDERS", owner: "LAUNCHFORGE", safe: true, reason: "Rewrite $PORT/$HOST to ${PORT}/${HOST} in the installed unit and generated launcher, pin Environment=PORT to the assigned port, daemon-reload, restart the owned service and retry the same step in the same run.", classification: "SYSTEMD", rootCause: "The service start command contained an unexpanded $PORT/$HOST placeholder (systemd only substitutes it as a whole word), so the server rejected its listen address.", nextAction: "AI Doctor normalizes the placeholders and retries in the same run; no project change is needed.", confidence: 0.95 },
  // ── systemd setup failures (journal status codes) ──
  { category: "systemd 203/EXEC permission", pattern: /203\/EXEC[\s\S]{0,400}permission denied|permission denied[\s\S]{0,400}203\/EXEC/i, remediationId: "REPAIR_LAUNCHER", owner: "INFRA", safe: true, reason: "The generated launcher/venv binary is not executable; repair its execute bit and line endings.", classification: "SYSTEMD", rootCause: "systemd could not execute the start command (203/EXEC, permission denied).", nextAction: "Make the start command executable on the server, then retry.", confidence: 0.92 },
  { category: "systemd 203/EXEC venv tool", pattern: /203\/EXEC[\s\S]{0,300}(uvicorn|gunicorn)|(uvicorn|gunicorn)[\s\S]{0,300}203\/EXEC/i, remediationId: "REINSTALL_VENV_TOOL", owner: "INFRA", safe: true, reason: "uvicorn/gunicorn is missing from the release virtualenv; reinstall declared dependencies there.", classification: "RUNTIME", rootCause: "systemd could not execute uvicorn/gunicorn (203/EXEC): it is missing from the release virtualenv.", nextAction: "Install the project dependencies into the release virtualenv, then retry.", confidence: 0.95 },
  { category: "systemd 203/EXEC", pattern: /203\/EXEC|failed to execute/i, remediationId: "REPAIR_LAUNCHER", owner: "LAUNCHFORGE", safe: true, reason: "Repair the generated launcher (execute bit/CRLF); a missing known tool is classified separately below.", classification: "SYSTEMD", rootCause: "systemd could not execute the start command (203/EXEC).", nextAction: "Check the start command path in the journal excerpt exists and is executable, then retry.", confidence: 0.85 },
  { category: "systemd 200/CHDIR", pattern: /200\/CHDIR|failed to change to directory|LAUNCHFORGE_WORKDIR_MISSING/i, remediationId: "REPAIR_WORKING_DIRECTORY", owner: "LAUNCHFORGE", safe: true, reason: "Repair WorkingDirectory traversal, ownership and the current-release pointer.", classification: "SYSTEMD", rootCause: "systemd could not change into the unit WorkingDirectory (200/CHDIR).", nextAction: "Confirm the release directory exists and the service user can traverse it, then retry.", confidence: 0.95 },
  { category: "systemd 217/USER", pattern: /217\/USER|failed to determine user credentials|failed to set up user/i, remediationId: "REPAIR_SERVICE_IDENTITY", owner: "LAUNCHFORGE", safe: true, reason: "Recreate the plan's system user/group and service directories.", classification: "SYSTEMD", rootCause: "systemd could not set up the service user (217/USER): the per-application identity is missing.", nextAction: "Create the service system user/group on the server, then retry.", confidence: 0.95 },
  { category: "systemd 226/NAMESPACE", pattern: /226\/NAMESPACE|failed to set up mount namespacing/i, remediationId: "REPAIR_SERVICE_IDENTITY", owner: "LAUNCHFORGE", safe: true, reason: "Recreate service directories/ownership the mount namespace needs.", classification: "SYSTEMD", rootCause: "systemd could not set up the mount namespace (226/NAMESPACE).", nextAction: "Confirm release/data/shared directories exist and are owned by the service user, then retry.", confidence: 0.9 },
  { category: "systemd start-limit", pattern: /start request repeated too quickly|start-limit-hit/i, remediationId: "RESET_FAILED_SERVICE", owner: "INFRA", safe: true, reason: "Reload unit definitions and clear the failed/start-limit state.", classification: "SYSTEMD", rootCause: "systemd refused to restart the service after repeated crashes (start-limit-hit).", nextAction: "Fix the crash in the journal excerpt, reset the failed state, then retry.", confidence: 0.92 },
  { category: "systemd unit not found", pattern: /unit\s+\S+\.service\s+(?:not found|could not be found|not loaded)|LAUNCHFORGE_UNIT_MISSING|failed to load unit/i, remediationId: "REINSTALL_SERVICE_UNIT", owner: "LAUNCHFORGE", safe: true, reason: "Reinstall the generated unit artifact from the release and reload systemd.", classification: "SYSTEMD", rootCause: "The systemd unit for this application is not installed/loaded on the server.", nextAction: "Reinstall the generated unit into /etc/systemd/system and run systemctl daemon-reload, then retry.", confidence: 0.92 },
  { category: "environment file missing", pattern: /failed to load environment files|LAUNCHFORGE_ENVFILE_MISSING/i, remediationId: "REPAIR_ENV_FILE", owner: "LAUNCHFORGE", safe: true, reason: "Recreate the runtime environment file with mode 600.", classification: "ENVIRONMENT", rootCause: "systemd could not load the EnvironmentFile: it is missing or unreadable.", nextAction: "Recreate the runtime env file (mode 600, service-user owned), then retry.", confidence: 0.92 },
  { category: "invalid ExecStart", pattern: /execstart.*empty|empty.*execstart/i, remediationId: "REVIEW_EXEC_START", owner: "LAUNCHFORGE", safe: false, reason: "The generated unit has an empty ExecStart.", classification: "SYSTEMD", rootCause: "The generated systemd unit has an empty ExecStart.", nextAction: "Re-plan the deployment so a valid start command is generated, then retry.", confidence: 0.9 },

  // ── Missing executable / runtime ──
  { category: "missing venv tool", pattern: /(?:missing executable|command not found|exec_missing)[\s\S]{0,120}(uvicorn|gunicorn)|(uvicorn|gunicorn)[\s\S]{0,80}(?:not found|missing)/i, remediationId: "REINSTALL_VENV_TOOL", owner: "INFRA", safe: true, reason: "Reinstall declared dependencies into the release virtualenv.", classification: "RUNTIME", rootCause: "The start command needs uvicorn/gunicorn, missing from the release virtualenv.", nextAction: "Install project dependencies into the release virtualenv, then retry.", confidence: 0.95 },
  { category: "missing system tool", pattern: new RegExp(`(?:missing executable|command not found|exec_missing|no such file)[\\s\\S]{0,120}\\b(${KNOWN_TOOLS.join("|")})\\b|\\b(${KNOWN_TOOLS.join("|")})\\b[\\s\\S]{0,80}(?:command not found|not installed|is not installed)`, "i"), remediationId: "INSTALL_SYSTEM_TOOL", owner: "INFRA", safe: true, reason: "Install the known system tool from distribution packages.", classification: "RUNTIME", rootCause: "A known system tool the start/build command needs is not installed on the server.", nextAction: "Install the named tool on the server, then retry.", confidence: 0.95 },
  { category: "health no working route", pattern: /LAUNCHFORGE_HEALTH_NO_ROUTE|no health route was found|every probed route returned 404/i, remediationId: "REPAIR_STATIC_ROOT", owner: "LAUNCHFORGE", safe: true, reason: "Locate real build output, repair generated serving config with SPA fallback, restart and verify a working URL.", classification: "SYSTEMD", rootCause: "The application is running but every probed route returned 404; generated serving configuration points at the wrong document root.", nextAction: "AI Doctor repairs the serving root automatically, verifies a working URL and continues in the same run; no manual action is needed.", confidence: 0.95 },
  { category: "missing package manager", pattern: /MISSING_PACKAGE_MANAGER|missing package manager|package manager.*(?:not detected|unknown|missing|not found)/i, remediationId: "ENSURE_PACKAGE_MANAGER", owner: "INFRA", safe: true, reason: "Ensure the package manager via its strategy chain (corepack/npm-global or pip), verify it, and fall back to npm/pip if needed.", classification: "RUNTIME", rootCause: "The package manager for this project was not detected or is not installed on the server.", nextAction: "AI Doctor installs/ensures the package manager automatically, verifies it, and continues in the same run; no manual action is needed.", confidence: 0.95 },
  { category: "missing runtime", pattern: /(?:command|executable|runtime).*(?:not found|missing)/i, remediationId: "VERIFY_RUNTIME_REQUIREMENT", owner: "INFRA", safe: false, reason: "Validate runtime availability before any mutation.", classification: "RUNTIME", rootCause: "A runtime/executable the project needs was not found on the server.", nextAction: "Declare the runtime in the repository so LaunchForge provisions it, or add the tool to the project, then retry.", confidence: 0.85 },
  { category: "runtime version", pattern: /unsupported runtime|version.*(?:old|unsupported)|unsupported class file|invalid target release/i, remediationId: "VERIFY_RUNTIME_VERSION", owner: "INFRA", safe: false, reason: "Validate the runtime requirement against server capabilities.", classification: "RUNTIME", rootCause: "The project was built/run against the wrong runtime version.", nextAction: "Declare the required runtime version in the repository (e.g. pom.xml, .nvmrc, pyproject.toml), then retry.", confidence: 0.85 },

  // ── Port / process conflicts (never kill unknown processes) ──
  { category: "port conflict", pattern: /address already in use|eaddrinuse|port \d+ (?:is )?(?:busy|occupied|bound|allocated|already in use)|bind.*(?:fail|error)/i, remediationId: "COLLECT_PORT_HEALTH_EVIDENCE", owner: "USER", safe: false, reason: "LaunchForge never kills unknown processes; the port holder must be stopped or the plan re-assigned.", classification: "PORT_CONFLICT", rootCause: "The assigned host port is already bound by another process.", nextAction: "Stop the process using the assigned port, or re-plan for a different port, then retry.", confidence: 0.92 },
  { category: "process conflict", pattern: /process already running|stale process|zombie|orphan process/i, remediationId: "COLLECT_PORT_HEALTH_EVIDENCE", owner: "USER", safe: false, reason: "Only a process proven deployment-owned may be stopped; collect evidence first.", classification: "PROCESS_CONFLICT", rootCause: "A stale/conflicting process is holding a resource this deployment needs.", nextAction: "Stop the stale process named in the evidence, then retry.", confidence: 0.85 },

  // ── Missing modules / dependencies ──
  { category: "python module not found", pattern: /no module named/i, remediationId: "REINSTALL_PYTHON_DEPENDENCIES", owner: "INFRA", safe: true, reason: "Reinstall declared Python dependencies into the release venv.", classification: "DEPENDENCY", rootCause: "The application crashed with ModuleNotFoundError (see root-cause lines for the module).", nextAction: "If the module is still missing, add its package to requirements.txt, commit it, and retry.", confidence: 0.88 },
  { category: "node module file missing", pattern: /cannot find module ['"][./]/i, remediationId: "COLLECT_DEPENDENCY_EVIDENCE", owner: "USER", safe: false, reason: "A file the code imports is missing from the repository.", classification: "USER_CODE", rootCause: "The application crashed: a relative module file it imports is missing from the repository.", nextAction: "Add the missing file to the repository (check .gitignore), commit it, and retry.", confidence: 0.92 },
  { category: "node module not found", pattern: /cannot find module/i, remediationId: "REINSTALL_NODE_DEPENDENCIES", owner: "INFRA", safe: true, reason: "Reinstall declared Node dependencies from the committed lockfile.", classification: "DEPENDENCY", rootCause: "The application crashed: Cannot find module (see root-cause lines).", nextAction: "If the module is still missing, add it to package.json dependencies, commit the lockfile, and retry.", confidence: 0.88 },
  { category: "dependency resolution", pattern: /resolutionimpossible|no matching distribution|could not find a version that satisfies|eresolve unable to resolve|lockfile does not match|err_pnpm_outdated_lockfile/i, remediationId: "COLLECT_DEPENDENCY_EVIDENCE", owner: "USER", safe: false, reason: "Declared dependencies cannot be resolved as committed.", classification: "DEPENDENCY", rootCause: "The declared dependencies cannot be resolved as committed.", nextAction: "Fix the manifest/lockfile in the project and commit it, then retry.", confidence: 0.95 },

  // ── Proxy configuration ──
  { category: "caddy config error", pattern: /adapting config using caddyfile|parsing caddyfile|error: adapting config|caddy[\s\S]{0,120}config[\s\S]{0,80}(?:error|invalid)/i, remediationId: "REPAIR_CADDY_CONFIG", owner: "LAUNCHFORGE", safe: true, reason: "Format, validate and reload the generated Caddyfile.", classification: "REVERSE_PROXY_FAILURE", rootCause: "Caddy rejected its configuration file (exact line in the journal excerpt).", nextAction: "AI Doctor validates/regenerates the generated Caddyfile, reloads, verifies health and continues; no manual action.", confidence: 0.88 },
  { category: "reverse proxy failure", pattern: /nginx.*upstream|upstream.*(?:refused|unavailable)|\b(?:502|503)\b/i, remediationId: "RELOAD_REVERSE_PROXY", owner: "INFRA", safe: true, reason: "Reload only after proxy configuration and backend health are validated.", classification: "REVERSE_PROXY_FAILURE", rootCause: "The reverse proxy cannot reach the application backend.", nextAction: "Confirm the app is listening on its assigned port, then reload the proxy and retry.", confidence: 0.82 },

  // ── Resource exhaustion ──
  { category: "disk full", pattern: /no space left on device|disk quota exceeded/i, remediationId: "CLEAN_DISK", owner: "INFRA", safe: true, reason: "Free LaunchForge scratch, apt cache and journal space.", classification: "FILESYSTEM", rootCause: "The server ran out of disk space.", nextAction: "Free disk space on the deployment filesystem, then retry.", confidence: 0.92 },
  { category: "oom killed", pattern: /out of memory|oom-kill|cannot allocate memory|killed process|memory cgroup out of memory|status=9\/kill|signal=killed/i, remediationId: "ADD_SWAP", owner: "INFRA", safe: true, reason: "Ensure swap space for memory pressure.", classification: "SERVER", rootCause: "The application process was killed for using too much memory (OOM).", nextAction: "Resize the server or add swap, reduce app memory use, then retry.", confidence: 0.88 },

  // ── Environment / exec format ──
  { category: "environment configuration issue", pattern: /missing required environment|environment variable.*(?:missing|not set|required)|keyerror:\s*['"][A-Z][A-Z0-9_]+['"]|env.*(?:missing|not set|undefined)/i, remediationId: "REVIEW_ENVIRONMENT_PRESENCE", owner: "USER", safe: false, reason: "Missing environment variable must be configured by the application owner.", classification: "USER_CONFIG", rootCause: "The application requires an environment variable that is not set (named in the root-cause lines).", nextAction: "Set the named variable in LaunchForge (Environment section), then retry.", confidence: 0.92 },
  { category: "exec format crlf", pattern: /exec format error[\s\S]{0,200}(?:\.sh|crlf)|(?:\.sh|crlf)[\s\S]{0,200}exec format error/i, remediationId: "REPAIR_LAUNCHER", owner: "LAUNCHFORGE", safe: true, reason: "Strip CRLF from the generated launcher and make it executable.", classification: "SYSTEMD", rootCause: "Exec format error: the launcher script likely has CRLF line endings.", nextAction: "Convert the launcher script to LF line endings, then retry.", confidence: 0.85 },
  { category: "exec format arch", pattern: /exec format error/i, remediationId: "COLLECT_EXECUTABLE_EVIDENCE", owner: "USER", safe: false, reason: "The binary was built for a different CPU architecture.", classification: "USER_CODE", rootCause: "Exec format error: the start binary was built for a different CPU architecture than this server.", nextAction: "Rebuild/commit the binary for this server's architecture, or start from source, then retry.", confidence: 0.88 },

  // ── DNS / TLS / network ──
  { category: "dns failure", pattern: /temporary failure in name resolution|could not resolve host|name or service not known|nxdomain|getaddrinfo failed|no such host/i, remediationId: "REPAIR_DNS", owner: "INFRA", safe: true, reason: "Configure DNS resolvers when none are configured; refuse when one already exists.", classification: "DNS", rootCause: "DNS resolution failed on the server.", nextAction: "Check /etc/resolv.conf and that the hostname is correct, then retry.", confidence: 0.85 },
  { category: "tls acme", pattern: /(?:obtaining certificate|acme|too many certificates|rate.?limit)[\s\S]{0,200}(?:certificate|acme|tls|ssl)/i, remediationId: "WAIT_AND_RETRY", owner: "INFRA", safe: true, reason: "Wait out ACME issuance/rate limiting, then retry.", classification: "TLS", rootCause: "TLS certificate issuance (ACME) failed or is rate-limited.", nextAction: "Confirm the domain DNS points at this server and ports 80/443 are reachable, wait out any rate limit, then retry.", confidence: 0.82 },
  { category: "tls certificate", pattern: /certificate has expired|certificate expired|x509:|ssl handshake|tls handshake|certificate verify failed/i, remediationId: "COLLECT_PORT_HEALTH_EVIDENCE", owner: "USER", safe: false, reason: "An expired/mismatched certificate needs renewal by its owner.", classification: "TLS", rootCause: "A TLS/SSL certificate problem stopped the application.", nextAction: "Renew/replace the certificate or fix the hostname it was issued for, then retry.", confidence: 0.88 },
  { category: "package lock", pattern: /could not get lock|unable to acquire the dpkg|another app is currently holding/i, remediationId: "WAIT_AND_RETRY", owner: "INFRA", safe: true, reason: "Wait for the other package operation to finish.", classification: "ENVIRONMENT", rootCause: "Another package operation is holding the system package lock.", nextAction: "Wait for the other package operation to finish, then retry.", confidence: 0.9 },
  { category: "network transient", pattern: /connection reset by peer|network is unreachable|no route to host|connection timed out/i, remediationId: "WAIT_AND_RETRY", owner: "INFRA", safe: true, reason: "Wait out the transient network condition, then retry.", classification: "NETWORK", rootCause: "A network connection failed or timed out.", nextAction: "Check the server's outbound network access to the named endpoint, then retry.", confidence: 0.85 },

  // ── Database / cache ──
  { category: "database connection", pattern: /could not connect to server|connection to server at|password authentication failed|access denied for user|econnrefused 127\.0\.0\.1:(?:5432|3306)/i, remediationId: "COLLECT_STARTUP_EVIDENCE", owner: "USER", safe: false, reason: "Database reachability/credentials are application configuration.", classification: "DATABASE", rootCause: "The application could not connect/authenticate to its database.", nextAction: "Confirm the database is running and DATABASE_URL in LaunchForge matches it, then retry.", confidence: 0.88 },
  { category: "redis connection", pattern: /econnrefused 127\.0\.0\.1:6379|redis[\s\S]{0,80}connection refused/i, remediationId: "COLLECT_STARTUP_EVIDENCE", owner: "USER", safe: false, reason: "Redis reachability is application configuration.", classification: "CACHE", rootCause: "The application could not connect to Redis on 127.0.0.1:6379.", nextAction: "Start Redis or point REDIS_URL at a running Redis, then retry.", confidence: 0.88 },

  // ── Permission / filesystem / volume / stale ──
  { category: "permission denied", pattern: /permission denied|operation not permitted|eacces/i, remediationId: "REPAIR_PERMISSIONS", owner: "INFRA", safe: true, reason: "Repair deployment directory ownership for the service identity.", classification: "PERMISSION", rootCause: "Permission denied: the service user cannot read/write a path the application needs.", nextAction: "Grant the service user ownership/write access to the deployment data directory, then retry.", confidence: 0.85 },
  { category: "volume failure", pattern: /volume.*(?:mount|failed)|mount.*failed|cannot mount/i, remediationId: "REPAIR_VOLUME_MOUNT", owner: "INFRA", safe: true, reason: "Repair only deployment-owned volume state after mount evidence is collected.", classification: "VOLUME_FAILURE", rootCause: "A deployment volume mount failed.", nextAction: "Check the volume/mount named in the evidence, then retry.", confidence: 0.82 },
  { category: "stale deployment", pattern: /stale release|old symlink|previous release|stale deployment|LAUNCHFORGE_RELEASE_MISSING/i, remediationId: "REPAIR_RELEASE_SYMLINK", owner: "LAUNCHFORGE", safe: true, reason: "Repair only the release pointer belonging to this deployment.", classification: "STALE_DEPLOYMENT", rootCause: "The current-release pointer is stale/dangling or the release directory is missing.", nextAction: "Repair the current pointer to this release (re-transfer if the release is missing), then retry.", confidence: 0.88 },
  { category: "docker failure", pattern: /docker.*(?:unhealthy|stopped|exited)|container.*(?:unhealthy|stopped|exited)/i, remediationId: "RESTART_OWNED_CONTAINER", owner: "INFRA", safe: true, reason: "Restart only the deployment-owned container after ownership checks.", classification: "DOCKER", rootCause: "The deployment-owned container stopped or is unhealthy.", nextAction: "Read the container logs in the evidence, fix that cause, then retry.", confidence: 0.82 },

  // ── Health timeout, then app-code crash, then generic systemd ──
  { category: "app code crash", pattern: /traceback \(most recent call last\)|syntaxerror|indentationerror|nameerror|typeerror|valueerror|attributeerror|cannot import name|panic:|exception in thread|unhandled exception|segmentation fault|core dumped/i, remediationId: "COLLECT_STARTUP_EVIDENCE", owner: "USER", safe: false, reason: "The application's own code crashed; LaunchForge never modifies application code.", classification: "USER_CODE", rootCause: "The application's own code crashed at startup; its traceback/error lines are in the evidence.", nextAction: "Fix the file and line named in the traceback/error lines, commit the fix, and retry.", confidence: 0.92 },
  { category: "health timeout", pattern: /no healthy response|health check.*(?:timed out|timeout)|never answered its health/i, remediationId: "WAIT_AND_RETRY", owner: "INFRA", safe: true, reason: "Wait for slow startup, then retry the deployment step once.", classification: "APPLICATION_STARTUP_FAILURE", rootCause: "The application never answered its health check in time.", nextAction: "Read the journal excerpt: fix the crash it shows, or make the app listen on the assigned PORT and answer the health path with 200, then retry.", confidence: 0.82 },
  { category: "systemd service failed", pattern: /failed to start|entered failed state|main process exited|failed with result/i, remediationId: "RESTART_OWNED_SERVICE", owner: "INFRA", safe: true, reason: "Restart only the plan-owned service once, then verify health.", classification: "SYSTEMD", rootCause: "The systemd service failed to start; the journal excerpt contains the application's startup output.", nextAction: "Read the journal excerpt for the application's startup error, fix that cause, then retry.", confidence: 0.8 },
  { category: "orchestration failure", pattern: /orchestrator|step failed|pipeline.*error/i, remediationId: "REFRESH_DEPLOYMENT_STATE", owner: "LAUNCHFORGE", safe: true, reason: "Reconcile deployment state before retrying a failed step.", classification: "DEPLOYMENT_ORCHESTRATION_FAILURE", rootCause: "A deployment orchestration step failed.", nextAction: "Retry the deployment; if it fails at the same step, read that step's diagnostics.", confidence: 0.8 },
];

export function lookupKnownFailure(failure: unknown): KnownIssue | undefined {
  const text = diagnosticText(failure);
  if (!text.trim()) return undefined;
  const rule = rules.find((x) => x.pattern.test(text));
  const runbook = lookupRunbook(text);
  if (rule) return { ...rule, signature: failureSignature(text), runbookId: runbook?.id };
  if (runbook) {
    return {
      category: runbook.id, signature: failureSignature(text),
      remediationId: runbook.safeActions[0] ?? "COLLECT_STARTUP_EVIDENCE",
      owner: "INFRA", safe: false,
      reason: "Runbook requires fresh evidence before mutation.",
      classification: runbook.classification, runbookId: runbook.id,
      rootCause: `Known failure pattern: ${runbook.id}.`,
      nextAction: "Review the collected evidence and apply the runbook's approved fix, then retry.",
      confidence: 0.7,
    };
  }
  return undefined;
}

export function normalizeFailure(failure: unknown): string {
  try {
    return String(typeof failure === "string" ? failure : JSON.stringify(failure ?? ""))
      .toLowerCase().replace(/\s+/g, " ").trim().slice(0, 8000);
  } catch { return String(failure).toLowerCase().slice(0, 8000); }
}

/** Exact error lines from failure text, for diagnosis evidence/report. */
export function rootCauseLines(failure: unknown, limit = 10): string[] {
  const text = diagnosticText(failure).replace(/\\n/g, "\n");
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
    .filter((l) => !/^=+\s.*\s=+$/.test(l));
  const tracebackAt = lines.map((l, i) => (/traceback \(most recent call last\)/i.test(l) ? i : -1))
    .filter((i) => i >= 0).pop();
  const chosen: string[] = [];
  if (tracebackAt !== undefined) chosen.push(...lines.slice(tracebackAt, tracebackAt + 20).slice(-limit));
  const errors = lines.filter((l) =>
    /error|exception|traceback|failed|denied|not found|no module|cannot|refused|killed|panic|emerg|invalid|missing|timed out|address already|no space|certificate|status=\d+\//i.test(l));
  for (const line of errors.slice(-limit)) if (!chosen.includes(line)) chosen.push(line);
  return chosen.slice(-limit).map((l) => l.slice(0, 300));
}
