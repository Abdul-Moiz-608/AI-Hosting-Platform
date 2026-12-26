"""Regression checks for source-based Python framework detection."""

from pathlib import Path

from app.repository_analysis import analyze_rules


def test_flask_source_is_not_misclassified_as_static(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("Werkzeug>=3\n", encoding="utf-8")
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "index.html").write_text("<h1>ok</h1>\n", encoding="utf-8")

    detection, _ = analyze_rules(tmp_path)

    assert detection.framework == "Flask"
    assert detection.runtime == "Python"
    assert detection.start_cmd == "python -m flask --app app run --host 0.0.0.0 --port ${PORT}"


def test_fastapi_source_is_detected_without_dependency_manifest(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n",
        encoding="utf-8",
    )

    detection, _ = analyze_rules(tmp_path)

    assert detection.framework == "FastAPI"
    assert detection.runtime == "Python"
