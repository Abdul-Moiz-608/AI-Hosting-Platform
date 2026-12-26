"""The approved environment store: encrypted values, referenced by ID.

:mod:`app.env_schema` discovers *which* variables a project needs.  This module
owns the other half: the values a user approved for them.

    user enters values -> LocalVault.encrypt -> environment_values row
                                                      |
                                        secret reference (the row id)
                                                      |
                    plans / events / API / dashboard carry the reference only
                                                      |
                    resolve_values() -> runtime env file on the target server

Three rules this module exists to enforce:

  * A value is encrypted before it is persisted, using the same vault that already
    protects deployment keys.
  * A value leaves this module in exactly one place - :func:`resolve_values`,
    called by the environment stage immediately before it writes the runtime file
    over SFTP.  Nothing else may call it.
  * Every other consumer sees a :class:`~app.execution_models.EnvVariableSchema`:
    a name, a confidence, a secret flag and a reference.  Never a value.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any, Iterable
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

try:
    from .env_schema import is_secret_name
    from .models import EnvironmentValue
    from .security import LocalVault
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from env_schema import is_secret_name
    from models import EnvironmentValue
    from security import LocalVault

logger = logging.getLogger(__name__)

# A value longer than this is a file, not an environment variable.
MAX_VALUE_BYTES = 64 * 1024
MAX_VARIABLES_PER_REQUEST = 500
_VALID_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


class EnvironmentStoreError(RuntimeError):
    """Raised when a value cannot be accepted or resolved."""


def validate_name(name: str) -> str:
    """Return the exact-case name, or raise when it is not a variable name."""
    candidate = (name or "").strip()
    if not _VALID_NAME.match(candidate):
        raise EnvironmentStoreError(
            f"'{candidate[:64]}' is not a valid environment variable name. Use letters, digits and "
            "underscores, starting with a letter or underscore."
        )
    return candidate


def _check_value(name: str, value: str) -> str:
    text = "" if value is None else str(value)
    if len(text.encode("utf-8", errors="ignore")) > MAX_VALUE_BYTES:
        # Deliberately reports only the name and the limit: the value must not
        # appear in an exception, which could reach a log or an API response.
        raise EnvironmentStoreError(
            f"The value for {name} is larger than {MAX_VALUE_BYTES // 1024} KB. Environment variables "
            "are not a transport for files; reference the file from a variable instead."
        )
    return text


# ── Writing ────────────────────────────────────────────────────────────────

def set_values(
    db,
    repository_url: str,
    values: dict[str, str],
    *,
    confirmed: Iterable[str] = (),
) -> dict[str, str]:
    """Store or replace approved values for ``repository_url``.

    Returns ``{name: secret_reference}`` - never the values. ``confirmed`` records
    the MEDIUM-confidence variables the user agreed to enforce, which is stored
    even for a variable the user chose not to give a value to.
    """
    if len(values) > MAX_VARIABLES_PER_REQUEST:
        raise EnvironmentStoreError(
            f"At most {MAX_VARIABLES_PER_REQUEST} environment variables can be submitted at once."
        )
    repository = (repository_url or "").strip()
    if not repository:
        raise EnvironmentStoreError("A repository is required to store environment values.")

    approved = {validate_name(name) for name in confirmed if str(name or "").strip()}
    cleaned = {validate_name(name): _check_value(validate_name(name), value)
               for name, value in (values or {}).items()}
    vault = LocalVault()
    existing = {row.name: row for row in _rows(db, repository)}
    references: dict[str, str] = {}
    now = datetime.utcnow()

    for name in sorted(set(cleaned) | approved):
        has_value = name in cleaned
        row = existing.get(name)
        if row is None:
            row = EnvironmentValue(
                id=str(uuid4()), repository_url=repository, name=name,
                encrypted_value="", is_secret=is_secret_name(name),
                confirmed=name in approved, has_value=False,
                created_at=now, updated_at=now,
            )
            db.add(row)
            existing[name] = row
        if has_value:
            value = cleaned[name]
            if value == "":
                # An explicitly blank submission clears the value rather than
                # storing an empty string that would satisfy a required check.
                row.encrypted_value = ""
                row.has_value = False
            else:
                row.encrypted_value = vault.encrypt(value.encode("utf-8"))
                row.has_value = True
        if name in approved:
            row.confirmed = True
        row.is_secret = bool(row.is_secret or is_secret_name(name))
        row.updated_at = now
        references[name] = row.id

    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Could not persist environment values for %s", repository)
        raise EnvironmentStoreError(
            "The environment values could not be saved. Please try again."
        ) from None
    logger.info(
        "Stored %s environment value(s) and %s confirmation(s) for %s",
        sum(1 for name in references if existing[name].has_value), len(approved), repository,
    )
    return references


def delete_value(db, repository_url: str, name: str) -> bool:
    """Remove one stored variable. Returns True when a row was removed."""
    row = (
        db.query(EnvironmentValue)
        .filter(
            EnvironmentValue.repository_url == (repository_url or "").strip(),
            EnvironmentValue.name == validate_name(name),
        )
        .first()
    )
    if row is None:
        return False
    db.delete(row)
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Could not delete environment value for %s", repository_url)
        raise EnvironmentStoreError("The environment value could not be removed.") from None
    return True


# ── Reading (references and flags only) ────────────────────────────────────

def _rows(db, repository_url: str) -> list[EnvironmentValue]:
    try:
        return (
            db.query(EnvironmentValue)
            .filter(EnvironmentValue.repository_url == (repository_url or "").strip())
            .order_by(EnvironmentValue.name.asc())
            .all()
        )
    except SQLAlchemyError:
        logger.exception("Could not read environment values for %s", repository_url)
        return []


def stored_references(db, repository_url: str) -> dict[str, str]:
    """``{name: secret_reference}`` for every variable that has a stored value."""
    return {row.name: row.id for row in _rows(db, repository_url) if row.has_value}


def provided_names(db, repository_url: str) -> set[str]:
    """Names with an approved value present."""
    return {row.name for row in _rows(db, repository_url) if row.has_value}


def confirmed_names(db, repository_url: str) -> set[str]:
    """Names whose MEDIUM-confidence requirement the user confirmed."""
    return {row.name for row in _rows(db, repository_url) if row.confirmed}


def summary(db, repository_url: str) -> list[dict[str, Any]]:
    """A value-free summary of the store, safe for an API response."""
    return [{
        "name": row.name,
        "secret_ref": row.id,
        "is_secret": bool(row.is_secret),
        "confirmed": bool(row.confirmed),
        "provided": bool(row.has_value),
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    } for row in _rows(db, repository_url)]


# ── Resolving (the only place a value is decrypted) ─────────────────────────

def resolve_values(db, repository_url: str, names: Iterable[str]) -> dict[str, str]:
    """Decrypt the approved values for ``names``.

    The **only** function in the platform that returns environment values. Its
    single caller is the environment stage, which writes them straight to the
    target server over SFTP and keeps no copy. Nothing here is logged: a failure
    reports the variable name and never the value or the ciphertext.
    """
    wanted = {str(name).strip() for name in names if str(name or "").strip()}
    if not wanted:
        return {}
    vault = LocalVault()
    resolved: dict[str, str] = {}
    unreadable: list[str] = []
    for row in _rows(db, repository_url):
        if row.name not in wanted or not row.has_value or not row.encrypted_value:
            continue
        try:
            resolved[row.name] = vault.decrypt(row.encrypted_value).decode("utf-8", errors="replace")
        except Exception:
            # Never chained and never logged with the payload: the underlying
            # error and its traceback frames can carry the ciphertext.
            unreadable.append(row.name)
    if unreadable:
        raise EnvironmentStoreError(
            f"{len(unreadable)} stored environment value(s) could not be decrypted "
            f"({', '.join(sorted(unreadable)[:5])}). Confirm VAULT_MASTER_KEY is unchanged, then "
            "re-enter those values."
        )
    return resolved


# ── Rendering the runtime environment file ─────────────────────────────────

# A newline inside a value cannot be represented in an env file that Docker's
# --env-file, systemd's EnvironmentFile and Compose's env_file all read the same
# way. The conventional encoding - and the one applications such as Firebase and
# Google service accounts already expect - is the two-character escape.
_NEWLINES = re.compile(r"\r\n|\r|\n")


def render_env_file(values: dict[str, str]) -> tuple[bytes, list[str]]:
    """Render ``KEY=value`` lines for the target server. Returns ``(bytes, notes)``.

    Deliberately unquoted single lines: that is the one format read identically by
    ``docker run --env-file``, Compose's ``env_file:`` and systemd's
    ``EnvironmentFile=``. Quoting would be interpreted by systemd and taken
    literally by Docker, so the same file would mean two different things.

    The returned notes describe *shape* changes only - never a value.
    """
    notes: list[str] = []
    lines = [
        "# Generated by LaunchForge immediately before startup, from the approved",
        "# environment store. Not part of the release, never committed, never",
        "# streamed. Mode 0600.",
    ]
    escaped: list[str] = []
    for name in sorted(values):
        value = values[name]
        if _NEWLINES.search(value):
            value = _NEWLINES.sub("\\\\n", value)
            escaped.append(name)
        lines.append(f"{name}={value}")
    if escaped:
        notes.append(
            f"{len(escaped)} value(s) contained line breaks and were written with '\\n' escapes so "
            f"the file stays readable by Docker, Compose and systemd alike: {', '.join(escaped[:5])}."
        )
    return ("\n".join(lines) + "\n").encode("utf-8"), notes
