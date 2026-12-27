"""Long-step evidence quality, install memory pre-check, glued detail.

Reported: a vanished install step (likely OOM on a small Linode) showed
the df row "/dev/sda 79G 3.8G 71G 6% /" as its exact error, and glued
DOCTOR_URL text kept appearing in doctor.status, likely from a stale
Doctor process the start scripts left running forever.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.doctor_tools import (
    EMPTY_STEP_LOG_LINE, build_step_diagnostics, meaningful_error_line,
    root_cause_lines,
)
from app.execution_models import StepDiagnostics
from app.main import sanitize_doctor_detail
from app.step_runner import _node_install, _node_memory_precheck

ROOT = Path(__file__).resolve().parent.parent
PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "node.js", "framework": "react"},
    "resources": {
        "host_port": 30908, "app_port": 3000,
        "deployment_path": "/opt/launchforge/test-react",
        "release_directory": "/opt/launchforge/test-react/releases/abc123",
        "current_symlink": "/opt/launchforge/test-react/current",
        "env_file_path": "/opt/launchforge/test-react/shared/.env",
        "service_name": "launchforge-test-react", "app_slug": "test-react",
        "service_user": "launchforge-test-react", "health_check_path": "/",
    },
    "steps": [{"id": "INSTALL_DEPENDENCIES", "title": "Install dependencies",
               "timeout_seconds": 900, "risk": "LOW", "rollback": "discard"}],
    "artifacts": [],
}
DF_LINE = "/dev/sda 79G 3.8G 71G 6% /"
RESOURCES = (
    "               total        used        free      shared  buff/cache   available\n"
    "Mem:             976         810          60           1         105          90\n"
    "Swap:              0           0           0\n"
    "NAME TYPE SIZE USED PRIO\n"
    "Filesystem      Size  Used Avail Use% Mounted on\n"
    f"{DF_LINE}\n"
    "tmpfs           488M     0  488M   0% /dev/shm\n"
    "0.52 0.31 0.18 1/214 12345\n"
)


def test_df_and_snapshot_lines_never_root_cause():
    text = (
        "[launchforge] install heartbeat: still working\n"
        "-rw-r--r-- 1 root root 0 Dec 27 10:00 .launchforge-install.log\n"
        "total 12\n"
        f"{RESOURCES}"
    )
    lines = root_cause_lines(text)
    assert DF_LINE not in lines
    assert not any("Mem:" in line or "Filesystem" in line or "heartbeat" in line
                   or line.startswith("[launchforge]") or "launchforge-install.log" in line
                   for line in lines)
    assert meaningful_error_line(text) == ""


def test_npm_err_preferred_over_snapshot_and_generic_lines():
    text = (
        "npm WARN deprecated foo@1.0.0\n"
        "something failed earlier\n"
        "npm ERR! code ERESOLVE\n"
        "npm ERR! ERESOLVE unable to resolve dependency tree\n"
        f"=== RESOURCES ===\n{RESOURCES}"
    )
    lines = root_cause_lines(text)
    assert lines[-1] == "npm ERR! ERESOLVE unable to resolve dependency tree"
    assert DF_LINE not in lines
    assert meaningful_error_line(text).startswith("npm ERR!")


def test_pip_error_and_oom_lines_preferred():
    assert meaningful_error_line(
        f"Collecting flask\nERROR: No matching distribution found\n{DF_LINE}"
    ).startswith("ERROR:")
    assert "Killed process" in meaningful_error_line(
        f"installing\nOut of memory: Killed process 42 (node)\n{DF_LINE}")


def test_empty_step_log_says_so_and_resources_separate():
    sections = {
        "step_log": "-rw-r--r-- 1 root root 0 Dec 27 10:00 "
                    "/opt/launchforge/x/.launchforge-install_dependencies.log\n",
        "kernel_oom": "",
        "resources": RESOURCES,
    }
    diag = build_step_diagnostics(
        PLAN, "INSTALL_DEPENDENCIES",
        "The step stopped on the host without recording an exit code.",
        sections)
    assert diag["root_cause_lines"] == [EMPTY_STEP_LOG_LINE]
    assert DF_LINE not in diag["root_cause"]
    assert DF_LINE in diag["resources"]          # context, separate field
    assert diag["step_log_tail"] == ""           # ls header stripped, log empty
    # Contract round-trips through the model the dashboard renders.
    model = StepDiagnostics(**diag)
    assert model.resources == diag["resources"]
    assert model.step_log_tail == ""


def test_empty_log_with_kernel_oom_names_oom_last():
    sections = {
        "step_log": "",
        "kernel_oom": "Out of memory: Killed process 42 (node) total-vm:900000kB",
        "resources": RESOURCES,
    }
    diag = build_step_diagnostics(PLAN, "INSTALL_DEPENDENCIES", "vanished", sections)
    assert diag["root_cause_lines"][0] == EMPTY_STEP_LOG_LINE
    assert "Killed process 42" in diag["root_cause_lines"][-1]
    assert DF_LINE in diag["resources"]
    assert DF_LINE not in diag["root_cause_lines"]


def test_step_log_tail_field_carries_log_not_ls_header():
    sections = {
        "step_log": "-rw-r--r-- 1 root root 120 Dec 27 10:00 /x/.log\n"
                    "npm ERR! code EINTEGRITY\n",
        "resources": RESOURCES,
    }
    diag = build_step_diagnostics(PLAN, "INSTALL_DEPENDENCIES", "failed", sections)
    assert diag["step_log_tail"].strip() == "npm ERR! code EINTEGRITY"
    assert diag["root_cause_lines"][-1] == "npm ERR! code EINTEGRITY"


def test_node_install_command_has_memory_precheck_cache_and_sized_heap():
    for include_dev in (True, False):
        cmd = _node_install(include_dev)
        # Swap pre-check: meminfo read, <2GB + no swap, approved swapfile.
        assert "/proc/meminfo" in cmd and "MemTotal" in cmd and "SwapTotal" in cmd
        assert "2097152" in cmd and "/swapfile.launchforge" in cmd
        assert "fallocate -l 2G /swapfile.launchforge" in cmd
        assert "dd if=/dev/zero of=/swapfile.launchforge bs=1M count=2048" in cmd
        assert "mkswap /swapfile.launchforge" in cmd
        assert "swapon /swapfile.launchforge" in cmd
        assert "continuing without swap" in cmd  # failure non-fatal, logged
        # RAM-sized heap, not a fixed 1024; preset NODE_OPTIONS preserved.
        assert 'NODE_OPTIONS="--max-old-space-size=$lf_heap"' in cmd
        assert "lf_heap=$((lf_ram_mb / 2))" in cmd
        assert '[ "$lf_heap" -lt 384 ]' in cmd and '[ "$lf_heap" -gt 2048 ]' in cmd
        assert '[ -z "${NODE_OPTIONS:-}" ]' in cmd
        # low-memory repair caps at min(1024, sized), never raises to 1024.
        assert 'lf_heap:-0}" -gt 1024' in cmd
        assert "export NODE_OPTIONS=--max-old-space-size=1024 npm_config_maxsockets" not in cmd
        # Shared cache + quiet-but-errors-visible npm config.
        assert "mkdir -p /opt/launchforge/.npm-cache" in cmd
        assert "npm_config_cache=/opt/launchforge/.npm-cache" in cmd
        assert "npm_config_audit=false" in cmd and "npm_config_fund=false" in cmd
        assert "npm_config_progress=false" in cmd
        # Repair modes preserved; lockfile respected, never regenerated.
        for mode in ("legacy-peer-deps", "lockfile-fallback", "registry-retry",
                     "low-memory", "clean-cache"):
            assert mode in cmd
        assert "npm ci" in cmd and "--package-lock=false" in cmd


@pytest.mark.skipif(not shutil.which("bash"), reason="bash required")
def test_memory_precheck_shell_sizes_heap_and_attempts_swap(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:        1048576 kB\nSwapTotal:             0 kB\n")
    stub = tmp_path / "bin"
    stub.mkdir()
    for name, body in (("fallocate", 'for last; do :; done; touch "$last"'),
                       ("mkswap", "exit 0"), ("swapon", "exit 0")):
        script = stub / name
        script.write_text(f"#!/bin/sh\n{body}\n")
        script.chmod(0o755)
    cmd = (_node_memory_precheck()
           .replace("/proc/meminfo", str(meminfo))
           .replace("/swapfile.launchforge", str(tmp_path / "swapfile.launchforge"))
           .replace("/opt/launchforge/.npm-cache", str(tmp_path / "npm-cache")))
    env = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}"}
    env.pop("NODE_OPTIONS", None)
    out = subprocess.run(
        ["bash", "-c", cmd + 'echo "HEAP=$lf_heap OPTS=$NODE_OPTIONS '
                              'CACHE=$npm_config_cache AUDIT=$npm_config_audit"'],
        capture_output=True, text=True, env=env, timeout=30)
    assert out.returncode == 0, out.stderr
    assert "RAM=1024MB swap=0MB" in out.stdout
    assert "attempting approved 2G swap" in out.stdout
    assert "swap space ensured" in out.stdout
    # 1 GB box: heap is 512 MB, not the old fixed 1024 that OOMs it.
    assert "HEAP=512 OPTS=--max-old-space-size=512" in out.stdout
    assert f"CACHE={tmp_path / 'npm-cache'} AUDIT=false" in out.stdout
    assert (tmp_path / "swapfile.launchforge").exists()


@pytest.mark.skipif(not shutil.which("bash"), reason="bash required")
def test_memory_precheck_preserves_preset_node_options_and_big_ram(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:        8388608 kB\nSwapTotal:        2097152 kB\n")
    cmd = (_node_memory_precheck()
           .replace("/proc/meminfo", str(meminfo))
           .replace("/opt/launchforge/.npm-cache", str(tmp_path / "npm-cache")))
    env = {**os.environ, "NODE_OPTIONS": "--max-old-space-size=4096"}
    out = subprocess.run(
        ["bash", "-c", cmd + 'echo "HEAP=$lf_heap OPTS=$NODE_OPTIONS"'],
        capture_output=True, text=True, env=env, timeout=30)
    assert out.returncode == 0, out.stderr
    assert "attempting approved" not in out.stdout  # big RAM + swap: no swap attempt
    assert "HEAP=2048 OPTS=--max-old-space-size=4096" in out.stdout


def test_glued_doctor_detail_sanitized_unconditionally():
    glued = ("AI Doctor diagnosing with openai/gpt-oss-120b"
             "DOCTOR_URL=http://127.0.0.1:8010")
    cleaned = sanitize_doctor_detail(glued)
    assert cleaned == "AI Doctor diagnosing with openai/gpt-oss-120b"
    assert "DOCTOR_URL" not in cleaned
    # Other glued keys and mid-sentence glue are cut too.
    assert sanitize_doctor_detail(
        "model llama-3.3-70b-versatileGROQ_API_KEY=secret and more"
    ) == "model llama-3.3-70b-versatile and more"
    # A standalone, legitimate mention is untouched.
    legit = "Doctor not running (DOCTOR_URL=http://127.0.0.1:8010 in .env)"
    assert sanitize_doctor_detail(legit) == legit
    assert sanitize_doctor_detail(None) is None
    assert sanitize_doctor_detail("") == ""


def test_doctor_build_stamp_in_sync_across_ts_and_start_scripts():
    ts = (ROOT / "ai-deployment-doctor/src/integration/http.ts").read_text()
    ps1 = (ROOT / "start.ps1").read_text()
    sh = (ROOT / "start.sh").read_text()
    stamp = re.search(r'DOCTOR_BUILD_STAMP = "([^"]+)"', ts).group(1)
    assert f'$expectedDoctorBuild = "{stamp}"' in ps1
    assert f'EXPECTED_DOCTOR_BUILD="{stamp}"' in sh
    assert "build: DOCTOR_BUILD_STAMP" in ts  # /health reports it
    # Stale Doctor is restarted via the recorded PID file, not left as-is.
    for script in (ps1, sh):
        assert "doctor.pid" in script
        assert "stale" in script.lower()
    assert "leaving it as is" in ps1 and "build $expectedDoctorBuild" in ps1
