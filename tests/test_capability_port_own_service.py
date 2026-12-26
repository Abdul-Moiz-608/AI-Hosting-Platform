"""Redeploy capability check: own running service on the assigned port
must not block deployment; a foreign listener still does."""
from app.capability_scanner import build_checks

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "framework": "FastAPI",
                  "package_manager": "pip"},
    "resources": {"host_port": 30118, "service_name": "launchforge-site",
                  "deployment_path": "/opt/launchforge/site"},
    "steps": [], "artifacts": [],
}

FACTS = {
    "arch": "x86_64", "ram_mb": "4096", "disk_free_mb": "20000",
    "release_writable": "yes", "pkg": "apt", "python3": "3.12.3",
    "venv": "present", "systemd": "present", "curl": "present",
    "listening": "22,30118",
}


def _port_check(facts):
    return next(c for c in build_checks(PLAN, facts) if c.key == "port_app")


def test_own_running_service_on_port_passes():
    check = _port_check({**FACTS, "service_active": "active"})
    assert check.outcome.value == "PASS"
    assert "this application's running service" in check.detected


def test_foreign_listener_on_port_still_blocks():
    check = _port_check({**FACTS, "service_active": "inactive"})
    assert check.outcome.value == "FAIL"


def test_free_port_passes():
    check = _port_check({**FACTS, "listening": "22",
                         "service_active": "inactive"})
    assert check.outcome.value == "PASS"
