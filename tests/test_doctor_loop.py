"""General Doctor loop: evidence -> ranked hypotheses -> approved fix -> learn."""
from app.doctor_loop import ERROR_TAXONOMY, Evidence, best_diagnosis, rank_hypotheses

PLAN = {"resources": {
    "release_directory": "/opt/launchforge/app/releases/abc123",
    "deployment_path": "/opt/launchforge/app",
    "service_name": "launchforge-app", "app_slug": "app",
    "current_symlink": "/opt/launchforge/app/current",
    "host_port": 30908, "health_check_path": "/",
}}


def test_taxonomy_covers_every_deployment_error_class():
    classes = {row["class"] for row in ERROR_TAXONOMY}
    for required in ("entrypoint", "missing-module-package", "missing-env-var",
                     "port-conflict", "permission", "syntax-config",
                     "database-connection", "build-failure", "runtime-version",
                     "memory-oom", "disk-full", "network-dns-tls", "proxy",
                     "systemd-unit", "file-not-found", "case-sensitivity",
                     "line-endings-shebang", "native-deps", "dependency-install",
                     "health-route", "unknown"):
        assert required in classes
    assert all(row["handling"] for row in ERROR_TAXONOMY)


def test_entrypoint_evidence_ranks_repair_entrypoint_first():
    ev = Evidence(step_id="VERIFY_HEALTH", step_output="health check failed",
                  sections={"journal": (
                      'ERROR: Error loading ASGI app. Could not import module "app.main".\n'
                      "Main process exited, code=exited, status=1/FAILURE"),
                      "release_tree": "main.py\nrequirements.txt",
                      "entrypoint_candidates": "main.py"})
    ranked = rank_hypotheses(ev, PLAN)
    assert ranked
    assert ranked[0].diagnosis.remediation_id == "REPAIR_ENTRYPOINT"
    assert ranked[0].diagnosis.owner in {"LAUNCHFORGE", "INFRA"}


def test_knowledge_base_boosts_verified_fix():
    ev = Evidence(step_id="VERIFY_HEALTH",
                  sections={"journal": 'Error loading ASGI app. Could not import module "app.main".'})
    base = rank_hypotheses(ev, PLAN)[0]
    sig = base.diagnosis.signature
    boosted = rank_hypotheses(ev, PLAN, knowledge=[
        {"signature": sig, "remediation_id": "REPAIR_ENTRYPOINT",
         "successes": 3, "failures": 0}])[0]
    assert boosted.score > base.score


def test_llm_proposal_must_pass_strict_policy():
    ev = Evidence(step_id="VERIFY_HEALTH", sections={"journal": "something odd"})
    # Shell-carrying proposal is rejected outright.
    ranked = rank_hypotheses(ev, PLAN, llm_proposal={
        "remediationId": "RESTART_OWNED_SERVICE", "command": "rm -rf /",
        "params": {"service": "launchforge-app"}, "confidence": 0.99})
    assert all(h.source != "llm" for h in ranked)
    # Unknown remediation ID rejected.
    ranked = rank_hypotheses(ev, PLAN, llm_proposal={
        "remediationId": "RUN_ANYTHING", "params": {}, "confidence": 0.99})
    assert all(h.source != "llm" for h in ranked)
    # Approved ID + typed params + confidence joins the ranking.
    ranked = rank_hypotheses(ev, PLAN, llm_proposal={
        "remediationId": "RESTART_OWNED_SERVICE",
        "params": {"service": "launchforge-app"}, "confidence": 0.9,
        "root_cause": "service wedged"})
    assert any(h.source == "llm" for h in ranked)


def test_fingerprint_stable_across_paths_and_numbers():
    a = Evidence(step_id="VERIFY_HEALTH",
                 sections={"journal": "ERROR no module named x at /opt/a/releases/111/main.py line 42"})
    b = Evidence(step_id="VERIFY_HEALTH",
                 sections={"journal": "ERROR no module named x at /opt/b/releases/222/main.py line 99"})
    assert a.fingerprint() == b.fingerprint()


def test_best_diagnosis_none_for_unrecognised():
    ev = Evidence(step_id="VERIFY_HEALTH", sections={"journal": "all quiet"})
    diag = best_diagnosis(ev, PLAN)
    assert diag is None or diag.remediation_id in (None, "RESTART_OWNED_SERVICE")
