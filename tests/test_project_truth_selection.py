"""Project-list truthfulness + strict repository selection.

Regression for 2026-12-27: Deployed Projects listed failed/stale
attempts on old IPs with green live links, and deployment selection
was not strict. Only an explicitly selected + confirmed repo/branch/
server may deploy, and only verified-live projects carry a live link.
"""
from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
from app.projects import list_projects


def _db():
    from sqlalchemy.pool import StaticPool
    engine = create_engine("sqlite:///:memory:",
                           connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _server(db, host, status="READY", fresh=True):
    server = Server(
        id=str(uuid4()), label=f"{host} server", host=host, ssh_port=22,
        status=status, public_key="pk", encrypted_private_key="enc",
        token_digest=str(uuid4()), token_expires_at=datetime.utcnow(),
        last_seen_at=datetime.utcnow() if fresh else datetime.utcnow() - timedelta(hours=5),
        bootstrapped_at=datetime.utcnow() - timedelta(hours=6),
        created_at=datetime.utcnow() - timedelta(days=1))
    db.add(server)
    db.commit()
    return server


def _run(db, server, repo, slug, port, status, *, minutes_ago=10, error=None):
    job = DeploymentJob(id=str(uuid4()), repository_url=repo,
                        owner="Abdul-Moiz-608", repo=slug, state=status,
                        repository_metadata={})
    plan = DeploymentPlanRecord(
        id=str(uuid4()), job_id=job.id, repository_url=repo, strategy="NATIVE",
        plan={"resources": {"app_slug": slug, "host_port": port,
                            "service_name": f"launchforge-{slug}",
                            "deployment_path": f"/opt/launchforge/{slug}",
                            "health_check_path": "/",
                            "verified_path": "/"}})
    run = DeploymentRun(
        id=str(uuid4()), job_id=job.id, server_id=server.id, plan_id=plan.id,
        status=status, error=error,
        created_at=datetime.utcnow() - timedelta(minutes=minutes_ago),
        finished_at=datetime.utcnow() - timedelta(minutes=minutes_ago - 1))
    db.add_all([job, plan, run])
    db.commit()
    return run


def _probe_ok(url):
    return {"checked": True, "healthy": True, "http_status": 200,
            "checked_at": "now", "detail": "HTTP 200"}


def _probe_down(url):
    return {"checked": True, "healthy": False, "http_status": None,
            "checked_at": "now", "detail": "connection refused"}


def test_only_verified_live_is_deployed_failed_and_stale_are_history():
    db = _db()
    live_server = _server(db, "139.162.156.106")
    old_server = _server(db, "161.35.229.50", fresh=False)
    _run(db, live_server, "https://github.com/Abdul-Moiz-608/REJS-testing",
         "abdul-moiz-608-rejs-testing", 30908, "SUCCEEDED", minutes_ago=5)
    _run(db, old_server, "https://github.com/Abdul-Moiz-608/Testing-repo",
         "abdul-moiz-608-testing-repo", 30769, "FAILED",
         minutes_ago=60, error="boom")
    _run(db, old_server, "https://github.com/Abdul-Moiz-608/todo-codewithMoiz",
         "abdul-moiz-608-todo-codewithmoiz", 30955, "FAILED", minutes_ago=50)
    # Succeeded once, but on a disconnected server: not live now.
    _run(db, old_server, "https://github.com/Abdul-Moiz-608/old-app",
         "abdul-moiz-608-old-app", 31000, "SUCCEEDED", minutes_ago=40)

    result = list_projects(db, probe=_probe_ok)
    assert [p["name"] for p in result["deployed"]] == ["abdul-moiz-608-rejs-testing"]
    deployed = result["deployed"][0]
    assert deployed["is_live"] is True
    assert deployed["live_url"] == "http://139.162.156.106:30908"
    assert len(result["history"]) == 3
    for entry in result["history"]:
        assert entry["live_url"] is None
        assert entry["is_live"] is False
        assert entry["history_reason"]


def test_unreachable_succeeded_has_no_live_link_but_stays_manageable():
    db = _db()
    server = _server(db, "139.162.156.106")
    _run(db, server, "https://github.com/Abdul-Moiz-608/REJS-testing",
         "abdul-moiz-608-rejs-testing", 30908, "SUCCEEDED")
    result = list_projects(db, probe=_probe_down)
    assert result["history"] == []
    project = result["deployed"][0]
    assert project["is_live"] is False
    assert project["live_url"] is None
    assert project["health"]["healthy"] is False


def test_dedupe_latest_per_repo_server_older_runs_history():
    db = _db()
    server = _server(db, "139.162.156.106")
    _run(db, server, "https://github.com/a/app", "a-app", 30908,
         "FAILED", minutes_ago=90, error="first attempt failed")
    _run(db, server, "https://github.com/a/app", "a-app", 30908,
         "SUCCEEDED", minutes_ago=5)
    result = list_projects(db, probe=_probe_ok)
    assert len(result["deployed"]) == 1
    assert len(result["history"]) == 1
    assert result["history"][0]["status"] == "FAILED"
    assert result["history"][0]["live_url"] is None


# ── Strict selection at job creation ─────────────────────────────────

@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient

    from app import main
    from app.github import BranchNotFound

    db = _db()
    server = _server(db, "139.162.156.106")
    # Unroutable TEST-NET host: stale heartbeat + SSH unreachable.
    stale = _server(db, "192.0.2.1", fresh=False)

    def override_db():
        yield db

    main.app.dependency_overrides[main.get_db] = override_db
    monkeypatch.setattr(main, "fetch_metadata", lambda repo: {
        "owner": repo.owner, "repo": repo.repo, "language": "JavaScript",
        "stars": 0, "visibility": "public", "archived": False,
        "empty_repo": False, "default_branch": "main", "url": repo.normalized_url})

    def fake_branch(repo, branch):
        if branch != "main":
            raise BranchNotFound(f"Branch '{branch}' does not exist.")
        return {"branch": branch, "commit_sha": "a" * 40}

    monkeypatch.setattr(main, "fetch_branch", fake_branch)
    monkeypatch.setattr(main, "enqueue_job", lambda job_id: None)
    yield TestClient(main.app), db, server, stale
    main.app.dependency_overrides.pop(main.get_db, None)


def _payload(server, **over):
    body = {"repository_url": "https://github.com/Abdul-Moiz-608/REJS-testing",
            "strategy": "native", "branch": "main",
            "server_id": server.id, "confirmed": True}
    body.update(over)
    return body


def test_selection_requires_confirmation_server_and_valid_branch(client):
    http, db, server, stale = client
    assert http.post("/api/deployment-jobs",
                     json=_payload(server, confirmed=False)).status_code == 422
    assert http.post("/api/deployment-jobs",
                     json=_payload(server, server_id=None)).status_code == 422
    assert http.post("/api/deployment-jobs",
                     json=_payload(stale)).status_code == 409
    assert http.post("/api/deployment-jobs",
                     json=_payload(server, branch="nope")).status_code == 422
    assert http.post("/api/deployment-jobs", json=_payload(
        server, repository_url="https://example.com/a/b")).status_code == 422
    # Nothing was created by any rejected selection.
    assert db.query(DeploymentJob).count() == 0


def test_valid_selection_creates_only_that_job_with_summary(client):
    http, db, server, _stale = client
    response = http.post("/api/deployment-jobs", json=_payload(server))
    assert response.status_code == 202
    selection = response.json()["selection"]
    assert selection["repository"] == "Abdul-Moiz-608/REJS-testing"
    assert selection["branch"] == "main"
    assert selection["server_host"] == "139.162.156.106"
    jobs = db.query(DeploymentJob).all()
    assert len(jobs) == 1
    assert jobs[0].repository_metadata["selected_branch"] == "main"
    assert jobs[0].repository_metadata["target_server_id"] == server.id


def test_duplicate_project_requires_explicit_redeploy_choice(client):
    http, db, server, _stale = client
    _run(db, server, "https://github.com/Abdul-Moiz-608/REJS-testing",
         "abdul-moiz-608-rejs-testing", 30908, "SUCCEEDED")
    response = http.post("/api/deployment-jobs", json=_payload(server))
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "DUPLICATE_PROJECT"
    assert db.query(DeploymentJob).count() == 1  # only the seeded job
    ok = http.post("/api/deployment-jobs",
                   json=_payload(server, redeploy_existing=True))
    assert ok.status_code == 202
    assert ok.json()["selection"]["existing_port"] == 30908


def test_history_cleanup_never_touches_succeeded(client):
    http, db, server, _stale = client
    failed = _run(db, server, "https://github.com/a/b", "a-b", 30910,
                  "FAILED", error="boom")
    succeeded = _run(db, server, "https://github.com/a/c", "a-c", 30911,
                     "SUCCEEDED")
    assert http.post(f"/api/projects/history/{failed.id}/delete",
                     json={}).status_code == 400
    assert http.post(f"/api/projects/history/{succeeded.id}/delete",
                     json={"confirm": True}).status_code == 409
    cleared = http.post("/api/projects/history/clear-failed",
                        json={"confirm": True})
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] == 1
    remaining = [r.id for r in db.query(DeploymentRun).all()]
    assert remaining == [succeeded.id]
