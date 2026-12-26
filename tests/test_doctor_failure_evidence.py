from types import SimpleNamespace

from app.doctor_evidence import failure_context, validate_plan_artifacts


def test_failure_context_preserves_real_step_contract_and_last_success():
    run = SimpleNamespace(
        id="run-1", phase="EXECUTION", status="FAILED", error="generic wrapper",
        finished_at=None,
        execution={
            "failed_step_id": "PROVISION_RESOURCES",
            "steps": [
                {"step_id": "CREATE_RELEASE", "title": "Create release", "outcome": "SUCCEEDED", "started_at": "2026-08-31T13:38:32Z"},
                {
                    "step_id": "PROVISION_RESOURCES", "title": "Provision assigned resources", "outcome": "FAILED",
                    "command": "mkdir -p /opt/launchforge/app/data && docker network create launchforge-edge",
                    "exit_code": 6, "signal": None, "started_at": "2026-08-31T13:38:33Z",
                    "stdout": "", "stderr": "docker: network already exists\n", "output": "docker: network already exists\n",
                    "note": "The step exited with code 6.",
                },
            ],
        },
    )
    result = failure_context(run, "generic wrapper")
    assert result["failedStepId"] == "PROVISION_RESOURCES"
    assert result["failedCommand"].startswith("mkdir -p")
    assert result["exitCode"] == 6
    assert result["stderr"] == "docker: network already exists\n"
    assert result["lastSuccessfulStep"]["stepId"] == "CREATE_RELEASE"


def test_recovery_revalidates_generated_artifacts_before_mutation():
    valid = {
        "artifacts": [{
            "kind": "SYSTEMD_SERVICE", "path": "deploy/app.service", "status": "GENERATED",
            "source": "TEMPLATE", "content": "[Unit]\nDescription=app\n[Service]\nExecStart=/bin/app\n[Install]\nWantedBy=multi-user.target\n",
        }]
    }
    invalid = {
        "artifacts": [{
            "kind": "SYSTEMD_SERVICE", "path": "deploy/app.service", "status": "GENERATED",
            "source": "LLM", "content": "[Service]\nExecStart=\nsudo rm -rf /\n",
        }]
    }
    assert validate_plan_artifacts(valid)["passed"] is True
    report = validate_plan_artifacts(invalid)
    assert report["passed"] is False
    assert report["errors"]
