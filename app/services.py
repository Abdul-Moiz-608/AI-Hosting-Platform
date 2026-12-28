"""Background deployment-job processor hook used by deployment_queue."""
from __future__ import annotations

import logging
import tempfile
from datetime import datetime
from pathlib import Path
from uuid import uuid4

try:
    from .database import SessionLocal, ensure_doctor_schema
    from .models import DeploymentJob, DeploymentPlanRecord, RepositoryAnalysis
    from .ai_doctor_bridge import start_ai_doctor
    from .config import get_settings
    from .repository_analysis import (
        ANALYSIS_VERSION, AnalysisTimeout, RepositoryAnalysisError,
        analyze_repository_with_source,
        shallow_clone, repository_inventory
    )
    from .deployment_artifacts import collect_existing_artifacts
    from .deployment_planner import plan_repository
except ImportError:
    from database import SessionLocal, ensure_doctor_schema
    from models import DeploymentJob, DeploymentPlanRecord, RepositoryAnalysis
    from ai_doctor_bridge import start_ai_doctor
    from config import get_settings
    from repository_analysis import (
        ANALYSIS_VERSION, AnalysisTimeout, RepositoryAnalysisError,
        analyze_repository_with_source,
        shallow_clone, repository_inventory
    )
    from deployment_artifacts import collect_existing_artifacts
    from deployment_planner import plan_repository

logger = logging.getLogger(__name__)
ensure_doctor_schema()


def process_deployment_job(job_id: str) -> None:
    """Analyze one queued job. Deployment is intentionally not performed here."""
    db = SessionLocal()
    try:
        job = db.get(DeploymentJob, job_id)
        if not job:
            logger.warning("Analysis worker received unknown job %s", job_id)
            return
        if job.state not in {"QUEUED", "RUNNING"}:
            logger.info("Skipping job %s in state %s", job_id, job.state)
            return
        job.state = "RUNNING"
        job.updated_at = datetime.utcnow()
        db.commit()
        cached = db.query(RepositoryAnalysis).filter(
            RepositoryAnalysis.repository_url == job.repository_url,
        ).order_by(RepositoryAnalysis.created_at.desc()).first()
        # Clone only to identify the immutable revision. If it is cached, no
        # rule engine or LLM call is made for this job.
        job.state = "CLONING"
        job.updated_at = datetime.utcnow()
        db.commit()
        with tempfile.TemporaryDirectory(prefix="repo-analysis-") as temp:
            root = Path(temp) / "repository"
            selected_branch = (job.repository_metadata or {}).get("selected_branch")
            commit_sha = shallow_clone(job.repository_url, root, get_settings().analysis_timeout_seconds,
                                       branch=selected_branch)
            # Part D plans against this checkout. Both reads are bounded and
            # happen here so the repository is never cloned a second time.
            inventory = repository_inventory(root)
            existing_contents = collect_existing_artifacts(root, inventory)
            if cached and cached.commit_sha == commit_sha and int(
                    (cached.detection or {}).get("analysis_version") or 0) >= ANALYSIS_VERSION:
                analysis = cached
                if not cached.inventory:
                    cached.inventory = inventory
                logger.info("Using cached repository analysis for %s at %s", job.repository_url, commit_sha)
            else:
                job.state = "ANALYZING"
                job.updated_at = datetime.utcnow()
                db.commit()
                detection, analysis_source = analyze_repository_with_source(root)
                if cached and cached.commit_sha == commit_sha:
                    # Stale-analyzer cache for the same commit: update in
                    # place (unique repo+commit), never insert a duplicate.
                    cached.job_id = job.id
                    cached.detection = detection.model_dump()
                    cached.inventory = inventory
                    cached.analysis_source = analysis_source
                    analysis = cached
                else:
                    analysis = RepositoryAnalysis(id=str(uuid4()), job_id=job.id, repository_url=job.repository_url, commit_sha=commit_sha, detection=detection.model_dump(), inventory=inventory, analysis_source=analysis_source)
                    db.add(analysis)
        job.state = "TEMPLATE_SELECTED"
        job.updated_at = datetime.utcnow()
        db.commit()
        _plan_deployment(db, job, analysis, inventory, existing_contents)
        job.state = "READY"
        job.error = None
        job.updated_at = datetime.utcnow()
        db.commit()
        plan_record = db.query(DeploymentPlanRecord).filter(
            DeploymentPlanRecord.job_id == job.id,
        ).order_by(DeploymentPlanRecord.created_at.desc()).first()
        if plan_record:
            start_ai_doctor(db, job, analysis, plan_record)
        logger.info("Repository analysis completed for job %s", job_id)
    except AnalysisTimeout as exc:
        db.rollback()
        _fail_job(db, job_id, str(exc))
    except RepositoryAnalysisError as exc:
        db.rollback()
        _fail_job(db, job_id, str(exc))
    except Exception:
        db.rollback()
        logger.exception("Unexpected repository analysis failure for job %s", job_id)
        _fail_job(db, job_id, "Repository analysis failed unexpectedly.")
    finally:
        db.close()


def _plan_deployment(db, job: DeploymentJob, analysis: RepositoryAnalysis, inventory: list[str], existing_contents: dict[str, str]) -> None:
    """Part D: compile the deployment plan from the analysis Part C just produced.

    Planning never blocks the analysis result. A planning failure is recorded and
    the job still reaches READY so the existing pipeline keeps its behaviour.
    """
    job.state = "PLANNING"
    job.updated_at = datetime.utcnow()
    db.commit()
    try:
        plan = plan_repository(
            db,
            repository_url=analysis.repository_url,
            detection=analysis.detection or {},
            commit_sha=analysis.commit_sha,
            job_id=job.id,
            inventory=inventory or analysis.inventory or [],
            existing_contents=existing_contents,
            requested_strategy=job.strategy,
        )
        logger.info(
            "Deployment plan %s compiled for job %s (strategy=%s, steps=%s, valid=%s)",
            plan.plan_id, job.id, plan.strategy.strategy.value, len(plan.steps), plan.valid,
        )
    except Exception:
        db.rollback()
        logger.exception("Deployment planning failed for job %s", job.id)


def _fail_job(db, job_id: str, message: str) -> None:
    try:
        job = db.get(DeploymentJob, job_id)
        if job:
            job.state = "FAILED"
            job.error = message
            job.updated_at = datetime.utcnow()
            db.commit()
        logger.warning("Repository analysis failed for job %s: %s", job_id, message)
    except Exception:
        db.rollback()
        logger.exception("Could not persist analysis failure for job %s", job_id)
