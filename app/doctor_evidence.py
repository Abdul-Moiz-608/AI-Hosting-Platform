"""Evidence contracts shared by the Python executor and the AI Doctor.

The execution pipeline already records a rich step result. This module turns that
record into a bounded failure envelope without allowing the Doctor to invent a
command or a diagnosis. Artifact checks are deliberately repeated at recovery
time so a stale or changed plan cannot be remediated blindly.
"""
from __future__ import annotations

from typing import Any

try:
    from .deployment_models import ArtifactKind
    from .deployment_validation import validate_artifact
except ImportError:
    from deployment_models import ArtifactKind
    from deployment_validation import validate_artifact


MAX_FAILURE_CHARS = 6_000
MAX_ARTIFACT_CHARS = 4_000


def _text(value: Any, limit: int = MAX_FAILURE_CHARS) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else f"{text[:limit]}\n… truncated"


def validate_plan_artifacts(plan: dict[str, Any] | None) -> dict[str, Any]:
    """Revalidate every plan artifact using the platform-owned static validators."""
    artifacts = (plan or {}).get("artifacts") or []
    reports: list[dict[str, Any]] = []
    for raw in artifacts:
        if not isinstance(raw, dict):
            reports.append({"kind": "UNKNOWN", "path": "", "valid": False, "errors": ["Artifact entry is not an object."], "warnings": []})
            continue
        kind_value = str(raw.get("kind") or "UNKNOWN")
        path = str(raw.get("path") or "")
        try:
            kind = ArtifactKind(kind_value)
            content = raw.get("content")
            if content is not None and not isinstance(content, str):
                report = {"kind": kind_value, "path": path, "valid": False, "errors": ["Artifact content is not text."], "warnings": []}
            else:
                validation = validate_artifact(kind, path, content)
                report = validation.model_dump(mode="json")
        except ValueError:
            report = {"kind": kind_value, "path": path, "valid": False, "errors": ["Artifact kind is not registered."], "warnings": []}
        report.update({
            "status": raw.get("status"),
            "source": raw.get("source"),
            "content": _text(raw.get("content"), MAX_ARTIFACT_CHARS),
        })
        reports.append(report)
    errors = [f"{item.get('path') or item.get('kind')}: {error}" for item in reports if not item.get("valid") for error in item.get("errors") or ["invalid artifact"]]
    return {
        "passed": not errors and not any(item.get("status") == "FAILED" for item in reports),
        "artifacts": reports[:100],
        "errors": errors[:30],
        "checked": len(reports),
    }


def failure_context(run: Any, message: str = "", events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Extract the concrete failed step and last successful event from a run."""
    execution = getattr(run, "execution", None) or {}
    steps = execution.get("steps") if isinstance(execution, dict) else []
    steps = steps if isinstance(steps, list) else []
    failed_id = str(execution.get("failed_step_id") or "") if isinstance(execution, dict) else ""
    failed = next((step for step in steps if isinstance(step, dict) and step.get("step_id") == failed_id), None)
    failed = failed or next((step for step in steps if isinstance(step, dict) and step.get("outcome") == "FAILED"), None)
    successful = [step for step in steps if isinstance(step, dict) and step.get("outcome") in {"SUCCEEDED", "SKIPPED"}]
    last_successful = successful[-1] if successful else None
    event_success = None
    if events:
        event_success = next((event for event in reversed(events) if event.get("type") == "step.end" and isinstance(event.get("data"), dict) and event.get("data", {}).get("outcome") in {"SUCCEEDED", "SKIPPED"}), None)
    step = failed or {}
    return {
        "runId": getattr(run, "id", None),
        "phase": getattr(run, "phase", None),
        "status": getattr(run, "status", None),
        "failedStepId": step.get("step_id") or failed_id or None,
        "failedStepTitle": step.get("title"),
        "failedCommand": _text(step.get("command")),
        "exitCode": step.get("exit_code"),
        "signal": step.get("signal"),
        "startedAt": step.get("started_at"),
        "finishedAt": getattr(run, "finished_at", None).isoformat() if getattr(run, "finished_at", None) else None,
        "durationSeconds": step.get("duration_seconds"),
        "stdout": _text(step.get("stdout")),
        "stderr": _text(step.get("stderr")),
        "output": _text(step.get("output")),
        "note": _text(step.get("note")),
        "actionableFailureReason": _text(step.get("actionable_failure_reason")),
        # Structured root-cause diagnostics (journal excerpt, classification,
        # tried fixes, next action), already secret-redacted at collection.
        "diagnostics": step.get("diagnostics") if isinstance(step.get("diagnostics"), dict) else None,
        "detached": bool(step.get("detached")),
        "resumed": step.get("resumed", 0),
        "executionError": _text(getattr(run, "error", None) or (execution.get("error") if isinstance(execution, dict) else None) or message),
        "lastSuccessfulStep": {
            "stepId": last_successful.get("step_id"),
            "title": last_successful.get("title"),
            "finishedAt": last_successful.get("started_at"),
        } if last_successful else None,
        "lastSuccessfulEvent": event_success,
    }
