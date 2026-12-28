"""npm repair chain: apt npm beside NodeSource Node is unresolvable.

Reproduced live 2026-12-28 deploying rejs-testing (static plan, Node 24
from NodeSource, npm binary absent): capability remediation attempted
the distribution `npm` package, apt refused with "held broken
packages", and the deployment blocked. The repair must chain corepack
-> reinstall nodejs (bundles npm) -> distribution npm last, and must
never merge npm into the generic package transaction.
"""
import subprocess

from app.capability_remediation import _install_command
from app.execution_models import CapabilityCheck, CheckOutcome


def _check(key):
    return CapabilityCheck(key=key, label=key, required="installed",
                           detected="missing", outcome=CheckOutcome.FAIL,
                           auto_fixable=True)


def test_npm_uses_repair_chain_not_apt_package():
    cmd = _install_command([_check("pkgmgr_npm")],
                           {"detection": {"runtime": "static"}})
    assert "corepack prepare npm@latest" in cmd
    assert "--reinstall" in cmd and "nodejs" in cmd
    # distribution npm only as the last-resort fallback in the chain
    assert cmd.index("--reinstall") < cmd.index("launchforge_try_install npm")
    # never in the merged "installing missing system tools" transaction
    assert "launchforge_try_install npm ;;" not in cmd
    subprocess.run(["bash", "-n"], input=cmd, text=True, check=True)


def test_npm_chain_with_node_runtime_plan():
    cmd = _install_command(
        [_check("pkgmgr_npm"), _check("runtime_node")],
        {"detection": {"runtime": "node", "runtime_requirements": [
            {"id": "node.js", "version": "20"}]}})
    assert "repairing npm" in cmd
    subprocess.run(["bash", "-n"], input=cmd, text=True, check=True)
