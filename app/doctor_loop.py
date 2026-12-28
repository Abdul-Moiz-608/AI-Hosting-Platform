"""General AI Doctor loop: evidence -> hypothesis -> approved fix -> verify.

This is the technique production deployment systems use instead of a flat
list of hardcoded if/else signatures:

1. **Structured evidence** is collected first (journal, step log, unit file,
   release tree, entrypoint candidates, process/port state, resources).
2. **Hypotheses are ranked**: deterministic analyzers score candidate root
   causes against the evidence; the knowledge base boosts fixes that have
   verifiably worked for the same failure signature before; an LLM (when a
   provider pool is configured) may propose a hypothesis, but it is only
   accepted after strict schema + policy validation (approved remediation
   ID + typed parameters — never shell text).
3. **One approved fix** is applied, the step is retried to *verify*, and on
   failure fresh evidence is collected and hypotheses are re-ranked (the
   tried fix cannot repeat). Bounded rounds per step and per run.
4. **Learning**: every signature -> fix outcome is persisted in the
   ``doctor_knowledge`` table; successful fixes are tried first next time,
   repeatedly failing ones are demoted. This is the workflow-doc
   requirement: the Doctor gets better with every deployment.

User-code causes (traceback, syntax error, dependency conflict, missing
secret only the user knows, unknown process on the port, hardware) are
never auto-mutated; they stop with the exact evidence and action.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

try:
    from .command_policy import Diagnosis, PolicyViolation, classify_failure, validate_request
except ImportError:  # pragma: no cover
    from command_policy import Diagnosis, PolicyViolation, classify_failure, validate_request

# ── Deployment error taxonomy ───────────────────────────────────────────────
# Every class of error that can block a deployment, mapped to how Doctor
# handles it. "auto" = approved in-run fix; "user" = genuine external need
# (exact evidence + action shown); "evidence" = gather more, then decide.
ERROR_TAXONOMY: tuple[dict[str, str], ...] = (
    {"class": "entrypoint", "examples": "uvicorn app.main not found, Flask app not found, wrong start file",
     "handling": "auto: REPAIR_ENTRYPOINT rescans release tree, regenerates launcher/unit"},
    {"class": "missing-module-package", "examples": "ModuleNotFoundError yaml, Cannot find module express",
     "handling": "auto: INSTALL_PYTHON_PACKAGE / reinstall declared dependencies"},
    {"class": "missing-env-var", "examples": "KeyError DATABASE_URL, SECRET_KEY not set",
     "handling": "user: exact variable named; value only the user knows"},
    {"class": "port-conflict", "examples": "address already in use",
     "handling": "auto if own service; user if unknown process (never killed)"},
    {"class": "permission", "examples": "EACCES, 200/CHDIR, 217/USER, 226/NAMESPACE",
     "handling": "auto: REPAIR_PERMISSIONS / identity / working directory"},
    {"class": "syntax-config", "examples": "SyntaxError in app code, invalid JSON/YAML config",
     "handling": "user for app code (exact file/line); auto for generated config"},
    {"class": "database-connection", "examples": "connection refused postgres/redis, auth failed",
     "handling": "user: credentials/host exact; auto DNS/firewall where platform-owned"},
    {"class": "build-failure", "examples": "tsc errors, webpack, native compile",
     "handling": "auto for toolchain/deps; user for source errors with exact lines"},
    {"class": "runtime-version", "examples": "EBADENGINE, requires python>=3.11, class file version",
     "handling": "auto: provision declared runtime version"},
    {"class": "memory-oom", "examples": "OOM-killed, JavaScript heap out of memory",
     "handling": "auto: swap + low-memory install/build modes"},
    {"class": "disk-full", "examples": "ENOSPC, no space left on device",
     "handling": "auto: CLEAN_DISK owned scratch/journal/apt cache"},
    {"class": "network-dns-tls", "examples": "could not resolve host, TLS handshake, ACME failure",
     "handling": "auto: REPAIR_DNS, registry retry; user: domain DNS records"},
    {"class": "proxy", "examples": "Caddy/Nginx config rejected, 502 upstream",
     "handling": "auto: validate/format/reload generated proxy config"},
    {"class": "systemd-unit", "examples": "203/EXEC, unit not found, start-limit-hit, $PORT unexpanded",
     "handling": "auto: reinstall/normalize unit, reset failed, repair launcher"},
    {"class": "file-not-found", "examples": "missing committed file, missing build output",
     "handling": "auto: static-root/entrypoint rediscovery; user: uncommitted file"},
    {"class": "case-sensitivity", "examples": "import App vs app.py on Linux, Main.js vs main.js",
     "handling": "auto: entrypoint rescan uses exact on-disk case"},
    {"class": "line-endings-shebang", "examples": "CRLF launcher, bad interpreter /bin/bash^M",
     "handling": "auto: REPAIR_LAUNCHER strips CRLF, fixes exec bit"},
    {"class": "native-deps", "examples": "node-gyp, gcc missing, psycopg2 build, exec format arch",
     "handling": "auto: install build toolchain; user: wrong-arch committed binary"},
    {"class": "package-manager", "examples": "pnpm/yarn/poetry not found, manager undetected, corepack unavailable",
     "handling": "auto: ENSURE_PACKAGE_MANAGER strategy chain (corepack/npm-global/pip), npm/pip install fallback, never escalates"},
    {"class": "dependency-install", "examples": "peer deps, cache corruption, registry 5xx, lockfile drift",
     "handling": "auto: REPAIR_DEPENDENCY_INSTALL modes, in-run retry"},
    {"class": "health-route", "examples": "root 404, health path mismatch, app on wrong port",
     "handling": "auto: health auto-discovery, port pinning, static root"},
    {"class": "unknown", "examples": "unrecognised crash",
     "handling": "evidence: collect tree/config/journal/import scan, re-rank, then decide"},
)


@dataclass
class Evidence:
    """Structured evidence packet for one failed step."""

    step_id: str
    step_output: str = ""
    sections: dict[str, str] = field(default_factory=dict)

    @property
    def text(self) -> str:
        try:
            from .doctor_tools import diagnostics_text
        except ImportError:
            from doctor_tools import diagnostics_text
        return diagnostics_text(self.step_output, self.sections)

    @property
    def has_release_tree(self) -> bool:
        return bool(self.sections.get("release_tree"))

    def fingerprint(self) -> str:
        """Stable signature for learning: normalised error lines only."""
        lines = []
        for line in self.text.splitlines():
            low = line.lower()
            if any(k in low for k in ("error", "exception", "traceback", "failed",
                                      "not found", "no module", "cannot", "denied",
                                      "refused", "killed", "invalid")):
                norm = re.sub(r"\d+", "#", line.strip().lower())
                norm = re.sub(r"/[a-z0-9._/-]+", "/path", norm)
                lines.append(norm[:200])
        basis = self.step_id + "\n" + "\n".join(lines[-8:])
        return hashlib.sha256(basis.encode()).hexdigest()[:32]


@dataclass
class Hypothesis:
    diagnosis: Diagnosis
    score: float
    source: str  # deterministic | knowledge-base | llm


def _kb_boost(signature: str, remediation_id: str | None,
              knowledge: list[dict[str, Any]] | None) -> float:
    if not remediation_id or not knowledge:
        return 0.0
    for row in knowledge:
        if row.get("signature") == signature and row.get("remediation_id") == remediation_id:
            ok, bad = int(row.get("successes") or 0), int(row.get("failures") or 0)
            if ok:
                return min(0.15, 0.05 * ok)
            if bad >= 2:
                return -0.2
    return 0.0


def rank_hypotheses(evidence: Evidence, plan: dict[str, Any],
                    knowledge: list[dict[str, Any]] | None = None,
                    llm_proposal: dict[str, Any] | None = None) -> list[Hypothesis]:
    """Rank candidate root causes for this evidence, best first.

    The deterministic classifier is the primary analyzer; the knowledge
    base adjusts its score from verified past outcomes; a schema-validated
    LLM proposal joins the ranking only if it passes the strict policy
    gate (approved ID, typed params, confidence >= 0.80 for mutating).
    """
    hypotheses: list[Hypothesis] = []
    diagnosis = classify_failure(evidence.step_id, evidence.text, plan)
    if diagnosis is not None:
        score = diagnosis.confidence + _kb_boost(
            diagnosis.signature or evidence.fingerprint(),
            diagnosis.remediation_id, knowledge)
        hypotheses.append(Hypothesis(diagnosis, round(score, 3), "deterministic"))

    if llm_proposal:
        try:
            spec, params = validate_request(llm_proposal)
        except PolicyViolation:
            spec = None
        if spec is not None and not any(
                h.diagnosis.remediation_id == spec.id for h in hypotheses):
            llm_diag = Diagnosis(
                classification=str(llm_proposal.get("classification") or "LLM_DIAGNOSIS"),
                owner=str(llm_proposal.get("owner") or "INFRA").upper(),
                confidence=float(llm_proposal.get("confidence") or 0.8),
                remediation_id=spec.id, params=params,
                root_cause=str(llm_proposal.get("root_cause") or "")[:400],
                signature="llm:" + spec.id.lower(),
            )
            hypotheses.append(Hypothesis(llm_diag, llm_diag.confidence - 0.05, "llm"))

    # Fallback strategy chains: one fix failing must not escalate while a
    # different approved strategy exists for the same root cause.
    if hypotheses:
        primary = hypotheses[0].diagnosis
        for fallback in _fallback_diagnoses(primary, plan):
            if not any(h.diagnosis.remediation_id == fallback.remediation_id
                       and h.diagnosis.params == fallback.params for h in hypotheses):
                hypotheses.append(Hypothesis(
                    fallback, round(max(0.81, primary.confidence - 0.07), 3),
                    "fallback-chain"))
    hypotheses.sort(key=lambda h: h.score, reverse=True)
    return hypotheses


def _fallback_diagnoses(primary: Diagnosis, plan: dict[str, Any]) -> list[Diagnosis]:
    """Alternative approved strategies for the same failure class."""
    rid, params = primary.remediation_id, dict(primary.params or {})
    out: list[Diagnosis] = []

    def add(remediation_id: str, new_params: dict[str, Any], note: str) -> None:
        out.append(Diagnosis(
            classification=primary.classification, owner=primary.owner,
            confidence=max(0.81, primary.confidence - 0.05),
            remediation_id=remediation_id, params=new_params,
            root_cause=(primary.root_cause or "") + f" Fallback strategy: {note}.",
            signature=(primary.signature or "unknown") + ":fallback:" + remediation_id.lower(),
            next_action=primary.next_action))

    det = plan.get("detection") or {}
    resources = plan.get("resources") or {}
    release = str(resources.get("release_directory") or "")
    if rid == "ENSURE_PACKAGE_MANAGER":
        manager = str(params.get("manager") or "npm")
        if manager in {"pnpm", "yarn", "bun", "corepack"}:
            add("ENSURE_PACKAGE_MANAGER", {"manager": "npm"},
                "ensure npm and install with the npm fallback")
            if release:
                add("REPAIR_DEPENDENCY_INSTALL",
                    {"release": release, "mode": "lockfile-fallback"},
                    "arm lockfile-fallback install mode")
        elif manager in {"poetry", "pipenv", "uv"}:
            add("ENSURE_PACKAGE_MANAGER", {"manager": "pip"},
                "ensure pip and install into the venv")
    elif rid == "INSTALL_SYSTEM_TOOL":
        tool = str(params.get("tool") or "")
        if tool in {"pnpm", "yarn", "bun", "corepack", "poetry", "pipenv", "uv", "npm", "pip"}:
            add("ENSURE_PACKAGE_MANAGER",
                {"manager": "pip" if tool == "pip" else tool},
                "package-manager strategy chain instead of distribution package")
    elif rid == "REPAIR_DEPENDENCY_INSTALL" and release:
        for mode in ("legacy-peer-deps", "clean-cache", "registry-retry",
                     "lockfile-fallback", "low-memory"):
            if mode != params.get("mode"):
                add("REPAIR_DEPENDENCY_INSTALL", {"release": release, "mode": mode},
                    f"install repair mode {mode}")
    elif rid in {"RESTART_OWNED_SERVICE", "RESET_FAILED_SERVICE",
                 "REPAIR_STATIC_ROOT"}:
        service = str(params.get("service") or resources.get("service_name") or "")
        slug = str(resources.get("app_slug") or resources.get("slug") or "")
        port = resources.get("host_port") if isinstance(resources.get("host_port"), int) else 0
        if rid != "REPAIR_STATIC_ROOT" and service and release and slug:
            add("REINSTALL_SERVICE_UNIT",
                {"release": release, "service": service, "slug": slug},
                "reinstall the generated unit, then restart")
        # Static/SPA serving chain. REPAIR_STATIC_ROOT as primary is
        # itself proof this is static serving - gating the fallback on
        # detection flags (staticish) ended the deployment after ONE
        # failed repair in the 2026-12-28 screenshot. Chain is
        # unconditional: python fallback -> rebuild output -> reinstall
        # unit -> restart, each HTTP-probe verified, until health 200.
        start_cmd = str(det.get("start_command") or "")
        staticish = rid == "REPAIR_STATIC_ROOT" or bool(det.get("static_output_dir")) \
            or "file-server" in start_cmd \
            or str(det.get("framework") or "").lower().startswith(
                ("react", "vue", "angular", "svelte", "static"))
        service = service or str(params.get("service") or "")
        release = release or str(params.get("release") or "")
        port = port or (params.get("port") if isinstance(params.get("port"), int) else 0)
        if staticish and service and release and port:
            if rid != "REPAIR_STATIC_ROOT":
                add("REPAIR_STATIC_ROOT",
                    {"service": service, "release": release, "port": int(port)},
                    "repair static serving root with SPA fallback")
            add("SERVE_STATIC_FALLBACK",
                {"service": service, "release": release, "port": int(port)},
                "python3 http.server fallback, HTTP-verified")
            add("BUILD_STATIC_OUTPUT", {"release": release},
                "run the project build script to produce missing output, then re-serve")
            if slug:
                add("REINSTALL_SERVICE_UNIT",
                    {"release": release, "service": service, "slug": slug},
                    "reinstall the generated unit, then restart")
            add("RESTART_OWNED_SERVICE", {"service": service},
                "restart the owned service and re-probe health")
    elif rid == "REPAIR_CADDY_CONFIG":
        # Relentless chain: minimal known-good config -> bypass proxy
        # (direct IP:port live link) -> static-root repair -> python
        # http.server fallback. Deployment ends only when a verified
        # HTTP 200 live URL exists or every strategy is exhausted.
        service = str(resources.get("service_name") or "")
        slug = str(params.get("slug") or resources.get("app_slug") or "application")
        port = resources.get("host_port") if isinstance(resources.get("host_port"), int) else 0
        rel = str(params.get("release") or release)
        if params.get("mode") != "minimal":
            add("REPAIR_CADDY_CONFIG",
                {"release": rel, "slug": slug, "mode": "minimal"},
                "regenerate minimal known-good http-only Caddy config")
        add("REPAIR_CADDY_CONFIG",
            {"release": rel, "slug": slug, "mode": "bypass"},
            "bypass proxy; app live on direct IP:port")
        if service and rel and port:
            add("REPAIR_STATIC_ROOT",
                {"service": service, "release": rel, "port": int(port)},
                "repair static serving root with SPA fallback")
            add("SERVE_STATIC_FALLBACK",
                {"service": service, "release": rel, "port": int(port)},
                "python3 http.server fallback, HTTP-verified")
        add("RELOAD_PROXY", {}, "reload the managed proxy")
    elif rid == "BUILD_STATIC_OUTPUT":
        service = str(resources.get("service_name") or "")
        port = resources.get("host_port") if isinstance(resources.get("host_port"), int) else 0
        rel = str(params.get("release") or release)
        if service and rel and port:
            add("REPAIR_STATIC_ROOT",
                {"service": service, "release": rel, "port": int(port)},
                "serve the freshly built output with SPA fallback")
            add("SERVE_STATIC_FALLBACK",
                {"service": service, "release": rel, "port": int(port)},
                "python3 http.server over the freshly built output")
    elif rid == "REPAIR_NGINX_CONFIG":
        add("RELOAD_PROXY", {}, "reload the managed proxy")
    elif rid == "REPAIR_ENTRYPOINT":
        service = str(params.get("service") or resources.get("service_name") or "")
        if service:
            add("RESET_FAILED_SERVICE", {"service": service},
                "clear failed state and restart after entrypoint repair")
    return out


def best_diagnosis(evidence: Evidence, plan: dict[str, Any],
                   knowledge: list[dict[str, Any]] | None = None,
                   llm_proposal: dict[str, Any] | None = None) -> Diagnosis | None:
    ranked = rank_hypotheses(evidence, plan, knowledge, llm_proposal)
    return ranked[0].diagnosis if ranked else None


# ── Knowledge base (learning) ───────────────────────────────────────────────

def load_knowledge(limit: int = 200) -> list[dict[str, Any]]:
    """Past signature->fix outcomes, best first. Never raises."""
    try:
        from .database import SessionLocal
        from .models import DoctorKnowledge
    except ImportError:
        try:
            from database import SessionLocal
            from models import DoctorKnowledge
        except Exception:
            return []
    try:
        with SessionLocal() as db:
            rows = (db.query(DoctorKnowledge)
                    .order_by(DoctorKnowledge.successes.desc())
                    .limit(limit).all())
            return [{"signature": r.signature, "remediation_id": r.remediation_id,
                     "successes": r.successes, "failures": r.failures} for r in rows]
    except Exception:
        return []


def record_outcome(signature: str, remediation_id: str, *, success: bool,
                   classification: str = "") -> None:
    """Persist one verified fix outcome. Never raises, never blocks deploy."""
    if not signature or not remediation_id:
        return
    try:
        from .database import Base, SessionLocal, engine
        from .models import DoctorKnowledge
    except ImportError:
        try:
            from database import Base, SessionLocal, engine
            from models import DoctorKnowledge
        except Exception:
            return
    try:
        Base.metadata.create_all(bind=engine, tables=[DoctorKnowledge.__table__])
        with SessionLocal() as db:
            row = (db.query(DoctorKnowledge)
                   .filter_by(signature=signature, remediation_id=remediation_id)
                   .first())
            if row is None:
                row = DoctorKnowledge(
                    signature=signature, remediation_id=remediation_id,
                    classification=classification[:48], successes=0, failures=0)
                db.add(row)
            if success:
                row.successes = int(row.successes or 0) + 1
            else:
                row.failures = int(row.failures or 0) + 1
            row.updated_at = datetime.utcnow()
            db.commit()
    except Exception:
        pass
