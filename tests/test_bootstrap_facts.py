"""Bootstrap handshake facts must be single-line JSON-safe strings.

Regression: `systemctl is-active ssh || systemctl is-active sshd ||
echo unknown` captured "inactive\\ninactive\\nunknown" (is-active prints
"inactive" and exits non-zero), embedding literal newlines in the
handshake JSON body -> HTTP 422 on hosts where neither unit is active.
Found by real local E2E bootstrap against sshd on a high port.
"""
import json
import os
import stat
import subprocess

import pytest

import app.main as main


def _facts_section() -> str:
    script = main.bootstrap_script_content()
    start = script.index("# ── 10. Collect system facts")
    end = script.index("# ── 11.")
    return script[start:end]


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_facts_section_produces_valid_json_when_sshd_units_inactive(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # systemctl stub: both unit names inactive (prints + non-zero exit),
    # exactly like a host whose SSH runs under another unit/port.
    stub = bindir / "systemctl"
    stub.write_text("#!/bin/sh\necho inactive\nexit 3\n")
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    docker = bindir / "docker"
    docker.write_text('#!/bin/sh\necho \'Docker "version" 1.0\\test\'\n')
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)

    snippet = (
        "set -euo pipefail\n"
        + _facts_section()
        + '\nprintf \'{"os":"%s","kernel":"%s","ram_mb":%s,"disk_gb":%s,'
          '"docker_version":"%s","sshd":"%s"}\' '
          '"$os" "$kernel" "$ram_mb" "$disk_gb" "$docker_version" "$sshd"\n'
    )
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"}
    result = subprocess.run(["bash", "-c", snippet], capture_output=True,
                            text=True, timeout=30, env=env)
    assert result.returncode == 0, result.stderr
    facts = json.loads(result.stdout)  # must not raise
    assert facts["sshd"] == "inactive"
    assert isinstance(facts["ram_mb"], int)
    assert isinstance(facts["disk_gb"], int)
    assert '"' not in facts["docker_version"]
    assert "\\" not in facts["docker_version"]
