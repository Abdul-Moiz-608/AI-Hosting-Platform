"""Regression: Caddy serving but health 404; Doctor looped proxy repair.

User journal (2026-12-28): systemd Started service, caddy admin endpoint
disabled warn, tls.cache.maintenance info, http.log "server running"
name static, "Caddy serving static files on :30908". App IS serving;
health failed in 0.5s (all-404 wrong root). Doctor misclassified
REVERSE_PROXY (unit contains caddy+--config+StandardError), repeated
REPAIR_CADDY_CONFIG 3x FIXED, static repairs appended ExecStart after
[Install] so systemd ignored it.
"""
import subprocess

from app.command_policy import (
    _repair_static_root, _serve_static_fallback, classify_failure)
from app.doctor_loop import Evidence, rank_hypotheses
from app.doctor_tools import build_step_diagnostics

JOURNAL = """Dec 28 07:49:36 localhost systemd[1]: Started launchforge-abdul-moiz-608-rejs-testing.service.
Dec 28 07:49:36 localhost launchforge-abdul-moiz-608-rejs-testing[101395]: {"level":"warn","msg":"admin endpoint disabled"}
Dec 28 07:49:36 localhost launchforge-abdul-moiz-608-rejs-testing[101395]: {"level":"info","logger":"tls.cache.maintenance","msg":"started background certificate maintenance"}
Dec 28 07:49:36 localhost launchforge-abdul-moiz-608-rejs-testing[101395]: {"level":"info","logger":"http.log","msg":"server running","name":"static","protocols":["h1","h2","h3"]}
Dec 28 07:49:36 localhost launchforge-abdul-moiz-608-rejs-testing[101395]: Caddy serving static files on :30908
EnvironmentFiles=/opt/launchforge/abdul-moiz-608-rejs-testing/shared/.env (ignore_errors=yes)
StandardError=journal
ExecStart=/usr/bin/caddy file-server --listen :30908 --config deploy/Caddyfile
"""

PLAN = {
    "detection": {"framework": "React", "static_output_dir": "dist",
                  "start_command": "caddy file-server --listen :${PORT} --root dist"},
    "resources": {"service_name": "launchforge-abdul-moiz-608-rejs-testing",
                  "app_slug": "abdul-moiz-608-rejs-testing",
                  "release_directory": "/opt/launchforge/abdul-moiz-608-rejs-testing/releases/abc",
                  "host_port": 30908, "health_check_path": "/"},
}


def test_serving_journal_not_caddy_config_failure():
    text = JOURNAL + "\nno healthy response from http://127.0.0.1:30908/ after 30 attempts (last HTTP 404)\n"
    diag = classify_failure("VERIFY_HEALTH", text, PLAN)
    assert diag is not None
    assert diag.classification != "REVERSE_PROXY_FAILURE"
    assert "Caddy rejected" not in diag.root_cause
    assert "127.0.0.1:30908" in diag.root_cause
    assert diag.remediation_id == "RESTART_OWNED_SERVICE"


def test_all_404_static_root_with_fallback_chain():
    text = JOURNAL + "\nLAUNCHFORGE_HEALTH_NO_ROUTE=1\n"
    hyps = rank_hypotheses(Evidence("VERIFY_HEALTH", text), PLAN)
    ids = [h.diagnosis.remediation_id for h in hyps]
    assert ids[0] == "REPAIR_STATIC_ROOT"
    assert "SERVE_STATIC_FALLBACK" in ids


def test_real_caddy_config_error_still_classified():
    text = "Error: adapting config using caddyfile: /etc/caddy/Caddyfile:3: unrecognized directive: bogus"
    diag = classify_failure("ATTACH_PROXY", text, PLAN)
    assert diag.classification == "REVERSE_PROXY_FAILURE"
    assert diag.remediation_id == "REPAIR_CADDY_CONFIG"


def test_static_repairs_execstart_inside_service_section():
    for fn in (_repair_static_root, _serve_static_fallback):
        cmd = fn({"service": "launchforge-x",
                  "release": "/opt/launchforge/x/releases/abc", "port": 30908}, {})
        assert subprocess.run(["bash", "-n"], input=cmd.encode()).returncode == 0
        # awk inserts ExecStart right after [Service], never appends at EOF
        assert "awk -v exec=" in cmd and "[Service]" in cmd
        assert "grep -v '^ExecStart='" in cmd
        assert "LAUNCHFORGE_FIX_VERIFIED" in cmd
        assert "127.0.0.1:30908" in cmd  # HTTP probe verification


def test_diagnostics_exact_health_evidence():
    text = JOURNAL + "\nno healthy response from http://127.0.0.1:30908/ after 30 attempts (last HTTP 404)\nnothing is listening on port 30908\n"
    diag = build_step_diagnostics(PLAN, "VERIFY_HEALTH", text, {"journal": JOURNAL}, [])
    joined = "\n".join(diag["root_cause_lines"])
    assert "no healthy response from http://127.0.0.1:30908/" in joined
    assert "Caddy serving static files" in joined
    assert diag["classification"] != "REVERSE_PROXY_FAILURE"
