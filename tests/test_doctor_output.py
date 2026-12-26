"""Output-based tests for the AI Doctor Python bridge, control adapter, and tools.

These tests verify the actual output and structure of each function rather than
just checking that code runs without errors. Every test asserts specific field
names, types, and values in the returned dictionaries.
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

# Ensure the app package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.doctor_tools import DiagnosticTool, diagnostic_tools, run_diagnostic_tools
from app.doctor_evidence import failure_context, validate_plan_artifacts, MAX_FAILURE_CHARS, MAX_ARTIFACT_CHARS


# ═══════════════════════════════════════════════════════════════
# OUTPUT TESTS: Doctor Tools
# ═══════════════════════════════════════════════════════════════

class TestDoctorToolsOutput(unittest.TestCase):
    """Verify diagnostic_tools() returns correct structure and values."""

    def test_native_plan_produces_correct_tool_count(self):
        plan = {
            "strategy": {"strategy": "NATIVE"},
            "resources": {"service_name": "launchforge-app", "container_name": "", "release_directory": "/opt/launchforge/app", "host_port": 30000},
        }
        tools = diagnostic_tools(plan)
        self.assertIsInstance(tools, tuple)
        self.assertGreater(len(tools), 14, "must have at least 14 diagnostic tools for NATIVE")
        for tool in tools:
            self.assertIsInstance(tool, DiagnosticTool)
            self.assertTrue(tool.id, "tool must have non-empty id")
            self.assertTrue(tool.group, "tool must have non-empty group")
            self.assertTrue(tool.description, "tool must have non-empty description")
            self.assertTrue(tool.command, "tool must have non-empty command")
            self.assertGreater(tool.timeout_seconds, 0, "timeout must be positive")
            self.assertGreater(tool.max_output_chars, 0, "max_output_chars must be positive")

    def test_docker_plan_produces_docker_specific_tools(self):
        plan = {
            "strategy": {"strategy": "DOCKER"},
            "resources": {"service_name": "", "container_name": "launchforge-app", "release_directory": "/opt/launchforge/app", "host_port": 30000},
        }
        tools = diagnostic_tools(plan)
        tool_ids = [t.id for t in tools]
        self.assertIn("docker_runtime", tool_ids, "Docker plan must include docker_runtime tool")
        self.assertIn("process_service", tool_ids, "must include process_service tool")

    def test_native_plan_includes_systemd_and_web_server_tools(self):
        plan = {
            "strategy": {"strategy": "NATIVE"},
            "resources": {"service_name": "launchforge-app", "release_directory": "/opt/launchforge/app"},
        }
        tools = diagnostic_tools(plan)
        tool_ids = [t.id for t in tools]
        self.assertIn("systemd_unit", tool_ids, "NATIVE plan must include systemd_unit tool")
        self.assertIn("web_servers", tool_ids, "NATIVE plan must include web_servers tool")

    def test_diagnostic_tool_fields_are_frozen(self):
        tool = DiagnosticTool(id="test", group="test", description="test", command="echo hi")
        with self.assertRaises(AttributeError):
            tool.id = "changed"

    def test_common_tools_present_in_all_plans(self):
        for strategy in ["NATIVE", "DOCKER", "DOCKER_COMPOSE"]:
            plan = {"strategy": {"strategy": strategy}, "resources": {"service_name": "app", "container_name": "app", "release_directory": "/opt/app", "host_port": 8000}}
            tools = diagnostic_tools(plan)
            tool_ids = [t.id for t in tools]
            for expected in ["server_baseline", "resource_snapshot", "network_snapshot", "executable_runtime", "filesystem_permissions", "database_cache", "application_health", "dns_resolution", "git_state", "security_access", "launchforge_deployment"]:
                self.assertIn(expected, tool_ids, f"{expected} must be present for strategy {strategy}")


class TestRunDiagnosticToolsOutput(unittest.TestCase):
    """Verify run_diagnostic_tools() returns structured output."""

    def test_returns_dict_with_tool_ids(self):
        mock_session = MagicMock()
        mock_result = MagicMock()
        mock_result.output = "Linux server 5.4.0\n"
        mock_session.run.return_value = mock_result

        plan = {"strategy": {"strategy": "NATIVE"}, "resources": {"service_name": "app", "release_directory": "/opt/app"}}
        results = run_diagnostic_tools(mock_session, plan)

        self.assertIsInstance(results, dict)
        self.assertIn("server_baseline", results)
        self.assertIn("resource_snapshot", results)
        self.assertIn("network_snapshot", results)
        self.assertIn("executable_runtime", results)

    def test_tool_output_is_truncated_to_max_chars(self):
        mock_session = MagicMock()
        long_output = "x" * 5000
        mock_result = MagicMock()
        mock_result.output = long_output
        mock_session.run.return_value = mock_result

        plan = {"strategy": {"strategy": "NATIVE"}, "resources": {"service_name": "app", "release_directory": "/opt/app"}}
        results = run_diagnostic_tools(mock_session, plan)

        for tool_id, output in results.items():
            tool = next((t for t in diagnostic_tools(plan) if t.id == tool_id), None)
            if tool:
                self.assertLessEqual(len(output), tool.max_output_chars, f"{tool_id} output must be truncated to max_output_chars")

    def test_tool_exception_probes_unavailable(self):
        mock_session = MagicMock()
        mock_session.run.side_effect = RuntimeError("SSH connection failed")

        plan = {"strategy": {"strategy": "NATIVE"}, "resources": {"service_name": "app", "release_directory": "/opt/app"}}
        results = run_diagnostic_tools(mock_session, plan)

        for tool_id, output in results.items():
            self.assertIn("probe unavailable", output, f"{tool_id} must report probe unavailable on exception")


# ═══════════════════════════════════════════════════════════════
# OUTPUT TESTS: Evidence Contracts
# ═══════════════════════════════════════════════════════════════

class TestFailureContextOutput(unittest.TestCase):
    """Verify failure_context() extracts correct fields from a run."""

    def test_returns_complete_failure_envelope(self):
        mock_run = MagicMock()
        mock_run.id = "run-001"
        mock_run.phase = "EXECUTION"
        mock_run.status = "FAILED"
        mock_run.error = "Step failed"
        mock_run.finished_at = None
        mock_run.execution = {
            "failed_step_id": "step-003",
            "steps": [
                {"step_id": "step-001", "title": "Clone repo", "outcome": "SUCCEEDED", "command": "git clone ...", "started_at": "2024-01-01T00:00:00Z"},
                {"step_id": "step-002", "title": "Install deps", "outcome": "SUCCEEDED", "command": "npm install", "started_at": "2024-01-01T00:01:00Z"},
                {"step_id": "step-003", "title": "Start service", "outcome": "FAILED", "command": "systemctl start app", "exit_code": 1, "stdout": "", "stderr": "Unit not found", "started_at": "2024-01-01T00:02:00Z"},
            ],
        }

        ctx = failure_context(mock_run, "Step failed")

        # Verify required fields
        self.assertEqual(ctx["runId"], "run-001")
        self.assertEqual(ctx["phase"], "EXECUTION")
        self.assertEqual(ctx["status"], "FAILED")
        self.assertEqual(ctx["failedStepId"], "step-003")
        self.assertEqual(ctx["failedStepTitle"], "Start service")
        self.assertEqual(ctx["failedCommand"], "systemctl start app")
        self.assertEqual(ctx["exitCode"], 1)
        self.assertEqual(ctx["stderr"], "Unit not found")
        self.assertIsNotNone(ctx["lastSuccessfulStep"])
        self.assertEqual(ctx["lastSuccessfulStep"]["stepId"], "step-002")
        self.assertEqual(ctx["lastSuccessfulStep"]["title"], "Install deps")

    def test_handles_missing_run(self):
        ctx = failure_context(None, "No run")
        self.assertEqual(ctx["executionError"], "No run")
        self.assertIsNone(ctx["runId"])

    def test_handles_no_failed_step(self):
        mock_run = MagicMock()
        mock_run.id = "run-002"
        mock_run.phase = "TRANSFER"
        mock_run.status = "FAILED"
        mock_run.error = "Transfer failed"
        mock_run.finished_at = None
        mock_run.execution = {"steps": [], "failed_step_id": ""}

        ctx = failure_context(mock_run, "Transfer failed")
        self.assertEqual(ctx["failedStepId"], None)
        self.assertEqual(ctx["executionError"], "Transfer failed")

    def test_output_is_truncated_to_max_chars(self):
        mock_run = MagicMock()
        mock_run.id = "run-003"
        mock_run.phase = "EXECUTION"
        mock_run.status = "FAILED"
        mock_run.error = None
        mock_run.finished_at = None
        mock_run.execution = {
            "failed_step_id": "step-001",
            "steps": [{"step_id": "step-001", "outcome": "FAILED", "stdout": "x" * 10000, "stderr": "y" * 10000}],
        }

        ctx = failure_context(mock_run, "")
        self.assertLessEqual(len(ctx["stdout"]), MAX_FAILURE_CHARS + 20, "stdout must be bounded (allowing for truncation suffix)")
        self.assertIn("truncated", ctx["stdout"])


class TestValidatePlanArtifactsOutput(unittest.TestCase):
    """Verify validate_plan_artifacts() returns correct structure."""

    def test_valid_plan_returns_passed_true(self):
        plan = {"artifacts": []}
        result = validate_plan_artifacts(plan)
        self.assertTrue(result["passed"])
        self.assertEqual(result["checked"], 0)
        self.assertEqual(result["artifacts"], [])

    def test_invalid_artifact_returns_passed_false(self):
        plan = {"artifacts": [{"kind": "INVALID_KIND", "path": "/test", "content": "x"}]}
        result = validate_plan_artifacts(plan)
        self.assertFalse(result["passed"])
        self.assertGreater(result["checked"], 0)
        self.assertGreater(len(result["errors"]), 0)

    def test_handles_none_plan(self):
        result = validate_plan_artifacts(None)
        self.assertTrue(result["passed"])
        self.assertEqual(result["checked"], 0)


# ═══════════════════════════════════════════════════════════════
# OUTPUT TESTS: Bridge Payload Structure
# ═══════════════════════════════════════════════════════════════

class TestDoctorPayloadOutput(unittest.TestCase):
    """Verify doctor_payload() constructs the correct bridge payload."""

    def test_payload_contains_required_fields(self):
        from app.ai_doctor_bridge import doctor_payload

        mock_job = MagicMock()
        mock_job.id = "job-123"
        mock_job.strategy = "NATIVE"
        mock_job.repository_metadata = {"url": "https://github.com/test/repo", "owner": "test", "repo": "repo"}

        mock_analysis = MagicMock()
        mock_analysis.detection = {"runtime": "python", "start_cmd": "gunicorn app:app", "runtime_version": "3.11"}
        mock_analysis.inventory = ["app.py", "requirements.txt"]

        mock_plan = MagicMock()
        mock_plan.plan = {
            "valid": True,
            "strategy": {"strategy": "NATIVE"},
            "resources": {"deployment_path": "/opt/app", "release_directory": "/opt/app/releases/1", "host_port": 30000, "service_name": "launchforge-app"},
            "artifacts": [],
            "errors": [],
        }

        payload = doctor_payload(mock_job, mock_analysis, mock_plan)

        # Verify required fields
        self.assertEqual(payload["deploymentJobId"], "job-123")
        self.assertEqual(payload["strategy"], "NATIVE")
        self.assertIsNotNone(payload["repository"])
        self.assertIsNotNone(payload["detectedStack"])
        self.assertEqual(payload["detectedStack"]["runtime"], "python")
        self.assertEqual(payload["currentDeploymentStep"], "PRE_DEPLOYMENT_AUDIT")
        self.assertFalse(payload["approved"])

        # Verify callback URLs contain the job ID
        self.assertIn("job-123", payload["statusCallbackUrl"])
        self.assertIn("job-123", payload["resultCallbackUrl"])
        self.assertIn("doctor-status", payload["statusCallbackUrl"])
        self.assertIn("doctor-result", payload["resultCallbackUrl"])

        # Verify executorBaseUrl is set
        self.assertTrue(payload["executorBaseUrl"], "executorBaseUrl must be non-empty")


# ═══════════════════════════════════════════════════════════════
# OUTPUT TESTS: Doctor Control Adapter
# ═══════════════════════════════════════════════════════════════

class TestDoctorControlOutput(unittest.TestCase):
    """Verify control adapter returns correct structured outputs."""

    def test_prevalidate_returns_structured_result(self):
        import app.doctor_control as dc
        from app.doctor_control import prevalidate

        mock_preflight = MagicMock(return_value={"capability": {"checks": []}, "environment": {}})
        mock_server_obj = MagicMock(id="srv-1")
        mock_plan_record = MagicMock(plan={"valid": True, "strategy": {"strategy": "NATIVE"}, "resources": {}, "artifacts": []})
        mock_validate = MagicMock(return_value={"passed": True, "artifacts": [], "errors": [], "checked": 0})

        original_preflight = dc.preflight
        try:
            dc.preflight = mock_preflight
            with patch.object(dc, "_server", return_value=mock_server_obj), \
                 patch.object(dc, "_plan", return_value=(MagicMock(), mock_plan_record)), \
                 patch.object(dc, "validate_plan_artifacts", mock_validate):
                mock_db = MagicMock()
                result = prevalidate(mock_db, "job-1", "srv-1")
        finally:
            dc.preflight = original_preflight

        self.assertIn("passed", result)
        self.assertIn("summary", result)
        self.assertIn("checks", result)
        self.assertIsInstance(result["checks"], list)

    def test_apply_remediation_rejects_unknown_id(self):
        from app.doctor_control import apply_remediation

        mock_db = MagicMock()
        result = apply_remediation(mock_db, "job-1", "UNKNOWN_REMEDIATION")
        self.assertFalse(result["succeeded"])
        self.assertIn("not registered", result["summary"])

    def test_apply_remediation_allows_valid_collect_id(self):
        from app.doctor_control import apply_remediation

        mock_db = MagicMock()
        # Mock the collect_evidence path
        with patch("app.doctor_control.collect_evidence") as mock_collect:
            mock_collect.return_value = {"stdout": "test output"}
            result = apply_remediation(mock_db, "job-1", "COLLECT_EXECUTABLE_EVIDENCE")
            self.assertTrue(result["succeeded"])
            self.assertIn("evidence", result)

    def test_rollback_refuses_without_valid_plan(self):
        from app.doctor_control import rollback

        mock_db = MagicMock()
        result = rollback(mock_db, "job-1")
        self.assertFalse(result["succeeded"])
        self.assertIn("refused", result["summary"].lower())


if __name__ == "__main__":
    unittest.main()
