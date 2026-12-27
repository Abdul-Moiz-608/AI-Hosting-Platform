"""Live link on deployment success: URL construction + serialization."""
from types import SimpleNamespace

from app.deployment_resources import build_live_urls
from app.execution_pipeline import serialize_run


def test_direct_ip_port_url():
    live = build_live_urls("139.162.156.106", {"host_port": 18080, "health_check_path": "/"})
    assert live["live_url"] == "http://139.162.156.106:18080"
    assert live["direct_url"] == live["live_url"]
    assert live["health_url"] is None


def test_port_80_omitted_and_health_path_link():
    live = build_live_urls("139.162.156.106", {"host_port": 80, "health_check_path": "/api/health"})
    assert live["live_url"] == "http://139.162.156.106"
    assert live["health_url"] == "http://139.162.156.106/api/health"


def test_public_domain_primary_local_domain_never_shown():
    live = build_live_urls("139.162.156.106", {
        "host_port": 18080, "reverse_proxy_host": "myapp.example.com",
        "health_check_path": "/health"})
    assert live["live_url"] == "https://myapp.example.com"
    assert live["direct_url"] == "http://139.162.156.106:18080"
    assert live["health_url"] == "https://myapp.example.com/health"

    local = build_live_urls("139.162.156.106", {
        "host_port": 18080, "reverse_proxy_host": "myapp.apps.local",
        "health_check_path": "/"})
    assert local["live_url"] == "http://139.162.156.106:18080"
    assert local["public_url"] is None


def test_localhost_never_live_link():
    assert build_live_urls("127.0.0.1", {"host_port": 8000})["live_url"] is None
    assert build_live_urls(None, {"host_port": 8000})["live_url"] is None
    assert build_live_urls("139.162.156.106", {})["live_url"] is None


def _run(status="SUCCEEDED"):
    return SimpleNamespace(
        id="r1", job_id="j1", server_id="s1", plan_id="p1", phase="DONE",
        status=status, capability=None, transfer=None, environment=None,
        validation=None, execution={"steps": []}, error=None,
        created_at=None, started_at=None, finished_at=None)


def test_serialize_succeeded_run_includes_live_url_from_persisted_plan():
    # Existing successful deployment: URL computed from persisted
    # server + plan, so it shows without redeploying.
    server = SimpleNamespace(host="139.162.156.106")
    plan = {"resources": {"host_port": 18081, "health_check_path": "/api/health",
                          "reverse_proxy_host": "app.apps.local"}}
    payload = serialize_run(_run(), server, plan)
    assert payload["live_url"] == "http://139.162.156.106:18081"
    assert payload["health_url"] == "http://139.162.156.106:18081/api/health"
    assert payload["port"] == 18081


def test_serialize_failed_run_has_no_live_url():
    server = SimpleNamespace(host="139.162.156.106")
    plan = {"resources": {"host_port": 18081}}
    assert serialize_run(_run("FAILED"), server, plan)["live_url"] is None
