"""Relentless Doctor: Caddy config loop ends at verified live link."""
import subprocess

from app.command_policy import classify_failure, render_command, validate_request, REMEDIATIONS
from app.deployment_artifacts import _template_caddyfile, TemplateContext
from app.deployment_models import DeploymentStrategy, ResourceAssignment
from app.doctor_loop import Evidence, rank_hypotheses
from app.doctor_tools import meaningful_error_line, root_cause_lines

PLAN = {"resources": {
    "release_directory": "/opt/launchforge/rejs/releases/abc",
    "deployment_path": "/opt/launchforge/rejs",
    "service_name": "launchforge-rejs", "app_slug": "rejs",
    "host_port": 30908, "reverse_proxy_host": "rejs.apps.local",
}}


def test_template_http_only_for_apps_local():
    res = ResourceAssignment(
        app_slug="rejs", service_name="launchforge-rejs",
        container_name="rejs-app", image_name="rejs:1", app_port=3000,
        host_port=30908, deployment_path="/opt/launchforge/rejs",
        release_directory="/opt/launchforge/rejs/releases/abc",
        current_symlink="/opt/launchforge/rejs/current",
        env_file_path="/opt/launchforge/rejs/shared/.env",
        reverse_proxy_host="rejs.apps.local")
    ctx = TemplateContext({"runtime": "Node.js"}, res, DeploymentStrategy.NATIVE)
    out = _template_caddyfile(ctx)
    assert "http://rejs.apps.local {" in out
    assert "Strict-Transport-Security" not in out


def test_classify_caddy_no_manual_action():
    d = classify_failure("VERIFY_HEALTH",
                         "Error: adapting config using caddyfile: invalid directive", PLAN)
    assert d.remediation_id == "REPAIR_CADDY_CONFIG"
    assert d.params["mode"] == "validate"
    assert "Fix the Caddyfile" not in d.next_action
    assert "AI Doctor" in d.next_action


def test_fallback_chain_relentless_order():
    ev = Evidence(step_id="VERIFY_HEALTH",
                  step_output="Error: adapting config using caddyfile: bad")
    hyps = rank_hypotheses(ev, PLAN)
    ids = [(h.diagnosis.remediation_id, h.diagnosis.params.get("mode"))
           for h in hyps]
    assert ids[0] == ("REPAIR_CADDY_CONFIG", "validate")
    assert ("REPAIR_CADDY_CONFIG", "minimal") in ids
    assert ("REPAIR_CADDY_CONFIG", "bypass") in ids
    assert any(i == "SERVE_STATIC_FALLBACK" for i, _ in ids)
    assert ids.index(("REPAIR_CADDY_CONFIG", "minimal")) < \
        ids.index(("REPAIR_CADDY_CONFIG", "bypass"))


def test_repair_command_validates_and_verifies():
    for mode in ("validate", "minimal", "bypass"):
        spec, params = validate_request({
            "remediationId": "REPAIR_CADDY_CONFIG", "owner": "LAUNCHFORGE",
            "confidence": 0.9,
            "params": {"release": "/opt/launchforge/rejs/releases/abc",
                       "slug": "rejs", "mode": mode}})
        cmd = render_command(spec, params, PLAN)
        assert "LAUNCHFORGE_FIX_VERIFIED" in cmd
        assert "caddy validate" in cmd
        subprocess.run(["bash", "-n"], input=cmd.encode(), check=True)
    spec, params = validate_request({
        "remediationId": "REPAIR_CADDY_CONFIG", "owner": "LAUNCHFORGE",
        "confidence": 0.9,
        "params": {"release": "/opt/launchforge/rejs/releases/abc",
                   "slug": "rejs", "mode": "minimal"}})
    cmd = render_command(spec, params, PLAN)
    assert "http://rejs.apps.local" in cmd  # no TLS for .local
    assert "reverse_proxy 127.0.0.1:30908" in cmd


def test_minimal_config_passes_real_caddy_validate(tmp_path):
    from app.command_policy import _minimal_caddyfile
    cfg = tmp_path / "Caddyfile"
    cfg.write_text(_minimal_caddyfile(PLAN, "rejs"))
    r = subprocess.run(["caddy", "validate", "--config", str(cfg),
                        "--adapter", "caddyfile"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_tls_info_lines_are_not_evidence():
    text = ('Dec 28 localhost svc[1]: {"level":"info","logger":'
            '"tls.cache.maintenance","msg":"started background '
            'certificate maintenance"}\n'
            "EnvironmentFile=/opt/x/shared/.env (ignore_errors=yes)\n"
            "StandardError=journal\n")
    assert meaningful_error_line(text) == ""
    assert root_cause_lines(text) == [] or all(
        "tls.cache" not in ln for ln in root_cause_lines(text))


def test_real_caddy_error_is_preferred():
    text = ('{"level":"info","logger":"tls.cache.maintenance"}\n'
            '{"level":"error","msg":"adapting config using caddyfile: '
            'unknown directive foo"}\n')
    assert "adapting config" in meaningful_error_line(text)
