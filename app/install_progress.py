"""Per-package install progress, parsed from a live install stream.

A dependency install is the longest part of most deployments, and until it
finishes it produces the only evidence that anything is happening.  This module
turns that output into structured progress events so the dashboard can show *which
package* is installing and *how far along* the install is, rather than an
indeterminate spinner.

    chunk of install output ->  InstallProgress(package, completed, total, percent)

Two modes, because only some ecosystems can name a denominator:

  * **Determinate.**  pip announces the exact set it is about to install
    (``Installing collected packages: a, b, c``) and apt announces how many
    packages are newly installed, so a real percentage exists.
  * **Indeterminate.**  npm, Maven and Go stream package names without ever
    stating a total.  Progress is then reported as a running count with the
    current package, and ``percent`` stays ``None`` - which is honest, and is what
    keeps the UI from inventing a number.

The parser is a pure function of the text it has seen: no shell, no network, no
state outside the instance.  That makes every rule below directly testable.
"""
from __future__ import annotations

import logging
import re
import shlex
from dataclasses import dataclass, field
from typing import Iterable

logger = logging.getLogger(__name__)

# Emitted by the install commands themselves when the manifest makes a total
# knowable before the install starts: "LAUNCHFORGE_INSTALL_TOTAL python 42".
TOTAL_MARKER = "LAUNCHFORGE_INSTALL_TOTAL"

# A package name never needs more than this, and the cap keeps a hostile log line
# out of the event stream.
MAX_NAME_CHARS = 80
# Progress events emitted per step. A 3000-package monorepo install must not push
# 3000 rows into the audit table, so the reporter thins them out past this point.
MAX_EVENTS = 400


@dataclass(frozen=True)
class InstallProgress:
    """One observable step of an installation."""

    # pip | npm | apt | go | maven | gradle | composer | bundler | generic
    scope: str
    # resolving | downloading | installing | done
    phase: str
    package: str = ""
    completed: int = 0
    total: int = 0

    @property
    def percent(self) -> int | None:
        """Whole-number percentage, or None when no denominator is known."""
        if self.total <= 0:
            return None
        return max(0, min(100, round(100 * self.completed / self.total)))

    def describe(self) -> str:
        """The log line the dashboard shows."""
        percent = self.percent
        position = f"{self.completed}/{self.total}" if self.total > 0 else str(self.completed)
        head = f"[{percent}%]" if percent is not None else "[…]"
        if self.phase == "done":
            return (
                f"[100%] {self.scope}: installed {self.completed} package(s)."
                if self.completed else f"[100%] {self.scope}: install finished."
            )
        verb = {"resolving": "resolving", "downloading": "downloading", "installing": "installing"}[self.phase]
        name = f" {self.package}" if self.package else ""
        return f"{head} {self.scope} {verb} {position}:{name}".rstrip(":")

    def to_dict(self) -> dict:
        return {
            "scope": self.scope, "phase": self.phase, "package": self.package,
            "completed": self.completed, "total": self.total, "percent": self.percent,
        }


def _clean(name: str) -> str:
    text = (name or "").strip().strip(",;'\"")
    # Strip a version qualifier: "express@4.18.2", "requests==2.31.0", "gin v1.9".
    text = re.split(r"[<>=!~]=?|@[\d^~]| v?\d", text, maxsplit=1)[0].strip()
    return text[:MAX_NAME_CHARS]


# ── Rules ──────────────────────────────────────────────────────────────────
# Each rule is (scope, phase, pattern, kind). ``kind`` says what the match means:
#   "package" - one named package reached this phase
#   "total"   - the match's first group is the denominator
#   "list"    - the match's first group is a comma-separated set: the exact total
#   "done"    - the install finished; the group, when numeric, is the final count

_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    # ── pip / uv / poetry (all speak pip's progress vocabulary) ───────────
    ("pip", "resolving", re.compile(r"(?m)^\s*Collecting\s+([^\s;]+)"), "package"),
    ("pip", "downloading", re.compile(r"(?m)^\s*Downloading\s+([^\s]+)"), "package"),
    ("pip", "installing", re.compile(r"(?m)^\s*Installing collected packages:\s*(.+)$"), "list"),
    ("pip", "installing", re.compile(r"(?m)^\s*Requirement already satisfied:\s*([^\s;]+)"), "package"),
    ("pip", "done", re.compile(r"(?m)^\s*Successfully installed\s+(.+)$"), "done"),
    # uv reports its own summary line.
    ("pip", "done", re.compile(r"(?m)^\s*(?:Installed|Prepared)\s+(\d+)\s+packages?"), "done"),

    # ── apt / dnf / apk ───────────────────────────────────────────────────
    ("apt", "downloading", re.compile(r"(?m)^Get:\d+\s+\S+\s+\S+\s+([^\s]+)"), "package"),
    ("apt", "installing", re.compile(r"(?m)^(?:Unpacking|Setting up)\s+([^\s(]+)"), "package"),
    ("apt", "total", re.compile(r"(\d+)\s+newly installed"), "total"),
    ("apt", "total", re.compile(r"(?m)^Installing\s*:\s*\S+\s+(\d+)/(\d+)"), "total"),

    # ── npm / yarn / pnpm ─────────────────────────────────────────────────
    # npm names packages only in verbose reify lines; yarn and pnpm are clearer.
    ("npm", "installing", re.compile(r"(?m)^\s*\[\d+/\d+\]\s+(?:\S+\s+)?([^\s.]+)"), "package"),
    ("npm", "downloading", re.compile(r"(?m)^\s*reify:([^:\s]+):"), "package"),
    ("npm", "resolving", re.compile(r"Progress:\s*resolved\s+(\d+)"), "total"),
    ("npm", "done", re.compile(r"(?m)^\s*(?:added|Packages:\s*\+)\s*(\d+)"), "done"),
    ("npm", "done", re.compile(r"(?m)^\s*up to date(?:,|\s|$)()"), "done"),

    # ── Go modules ────────────────────────────────────────────────────────
    ("go", "downloading", re.compile(r"(?m)^go:\s+downloading\s+([^\s]+)"), "package"),
    ("go", "installing", re.compile(r"(?m)^go:\s+extracting\s+([^\s]+)"), "package"),

    # ── Maven / Gradle ────────────────────────────────────────────────────
    ("maven", "downloading", re.compile(r"(?m)^\s*Downloading from [^:]+:\s*\S*?/([^/\s]+\.jar)"), "package"),
    ("maven", "installing", re.compile(r"(?m)^\s*Downloaded from [^:]+:\s*\S*?/([^/\s]+\.jar)"), "package"),
    ("gradle", "downloading", re.compile(r"(?m)^Download\s+\S*?/([^/\s]+)$"), "package"),

    # ── Composer / Bundler ────────────────────────────────────────────────
    ("composer", "installing", re.compile(r"(?m)^\s*-\s+(?:Installing|Downloading)\s+([^\s(]+)"), "package"),
    ("bundler", "installing", re.compile(r"(?m)^(?:Fetching|Installing)\s+([a-zA-Z][\w.-]*)"), "package"),
)

# The total the install command announced for itself.
_TOTAL_MARKER = re.compile(rf"(?m)^\s*{TOTAL_MARKER}\s+(\S+)\s+(\d+)\s*$")


class InstallProgressReporter:
    """Streaming parser: feed it chunks, get :class:`InstallProgress` events.

    A package is only ever counted once per scope, so re-reading a chunk boundary
    or a retried download cannot inflate the count past the total.
    """

    def __init__(self, *, max_events: int = MAX_EVENTS) -> None:
        self._buffer = ""
        self._totals: dict[str, int] = {}
        self._seen: dict[str, set[str]] = {}
        self._counts: dict[str, int] = {}
        self._finished: set[str] = set()
        self._emitted = 0
        self._max_events = max(1, max_events)
        # Set when the event budget is exhausted, so the caller can say so rather
        # than silently showing fewer packages than were installed.
        self.thinned = False

    # ── State ─────────────────────────────────────────────────────────────

    def _count(self, scope: str) -> int:
        return self._counts.get(scope, 0)

    def _record(self, scope: str, name: str) -> bool:
        """Count ``name`` for ``scope``. Returns False when already counted."""
        seen = self._seen.setdefault(scope, set())
        key = name.lower()
        if not key or key in seen:
            return False
        seen.add(key)
        self._counts[scope] = self._count(scope) + 1
        return True

    def _progress(self, scope: str, phase: str, package: str = "") -> InstallProgress:
        return InstallProgress(
            scope=scope, phase=phase, package=package,
            completed=self._count(scope), total=self._totals.get(scope, 0),
        )

    # ── Parsing ───────────────────────────────────────────────────────────

    def feed(self, chunk: str) -> list[InstallProgress]:
        """Consume one chunk of install output and return the new progress events.

        Only whole lines are parsed. A partial trailing line is held back until the
        next chunk completes it, so a package name split across two reads is never
        reported as two truncated packages.
        """
        if not chunk:
            return []
        self._buffer += chunk
        if "\n" not in self._buffer:
            return []
        complete, _, self._buffer = self._buffer.rpartition("\n")
        return self._parse(complete)

    def flush(self) -> list[InstallProgress]:
        """Parse whatever is left in the buffer, at end of stream."""
        remaining, self._buffer = self._buffer, ""
        return self._parse(remaining) if remaining.strip() else []

    def _parse(self, text: str) -> list[InstallProgress]:
        events: list[InstallProgress] = []

        # An announced total is authoritative and applies from now on.
        for scope, total in _TOTAL_MARKER.findall(text):
            try:
                value = int(total)
            except ValueError:
                continue
            if value > 0:
                self._totals[scope] = max(self._totals.get(scope, 0), value)

        for scope, phase, pattern, kind in _RULES:
            for match in pattern.finditer(text):
                raw = match.group(1) if match.groups() else ""
                if kind == "total":
                    value = int(raw) if raw.isdigit() else 0
                    if value > 0:
                        self._totals[scope] = max(self._totals.get(scope, 0), value)
                    continue
                if kind == "list":
                    names = [_clean(part) for part in raw.split()]
                    names = [name for name in names if name]
                    if names:
                        # pip states the exact set here, which is a real total.
                        self._totals[scope] = max(self._totals.get(scope, 0), len(names))
                    for name in names:
                        if self._record(scope, name):
                            events.append(self._progress(scope, phase, name))
                    continue
                if kind == "done":
                    if scope in self._finished:
                        continue
                    self._finished.add(scope)
                    if raw.isdigit():
                        final = int(raw)
                        self._counts[scope] = max(self._count(scope), final)
                        self._totals[scope] = max(self._totals.get(scope, 0), final)
                    else:
                        names = [_clean(part) for part in raw.split() if _clean(part)]
                        for name in names:
                            self._record(scope, name)
                        self._totals[scope] = max(self._totals.get(scope, 0), self._count(scope))
                    events.append(self._progress(scope, "done"))
                    continue
                name = _clean(raw)
                if name and self._record(scope, name):
                    events.append(self._progress(scope, phase, name))

        return self._budget(events)

    def _budget(self, events: list[InstallProgress]) -> list[InstallProgress]:
        """Keep the event stream bounded without hiding that it was thinned.

        Past the budget only phase changes and completions are kept, so a very
        large install still shows movement and still shows its final count.
        """
        kept: list[InstallProgress] = []
        for event in events:
            if self._emitted < self._max_events or event.phase == "done":
                kept.append(event)
                self._emitted += 1
            else:
                self.thinned = True
        return kept

    # ── Summary ───────────────────────────────────────────────────────────

    def summary(self) -> dict[str, dict[str, int | None]]:
        """Final per-scope counts, for the stage result contract."""
        scopes = set(self._counts) | set(self._totals)
        return {
            scope: {
                "completed": self._count(scope),
                "total": self._totals.get(scope, 0) or None,
            }
            for scope in sorted(scopes)
        }

    def describe(self) -> str:
        """A one-line summary of everything that was installed."""
        parts: list[str] = []
        for scope, values in self.summary().items():
            total = values["total"]
            completed = values["completed"]
            parts.append(f"{scope}: {completed}/{total}" if total else f"{scope}: {completed}")
        text = ", ".join(parts)
        if self.thinned:
            text = f"{text} (progress lines were thinned to keep the audit log bounded)"
        return text


def parse_stream(chunks: Iterable[str]) -> list[InstallProgress]:
    """Convenience helper: parse a complete stream in one call. Used by tests."""
    reporter = InstallProgressReporter()
    events: list[InstallProgress] = []
    for chunk in chunks:
        events.extend(reporter.feed(chunk))
    events.extend(reporter.flush())
    return events


def total_marker(scope: str, expression: str) -> str:
    """Shell that announces a knowable denominator before an install starts.

    ``expression`` is a shell expression printing the count. It is evaluated on the
    host, because the host is what has the manifest. A manifest that cannot be
    counted prints nothing, which leaves the install in indeterminate mode rather
    than reporting a percentage against a made-up total.
    """
    return (
        f"launchforge_total=$({expression} 2>/dev/null || echo 0); "
        f'case "${{launchforge_total:-0}}" in ""|0|*[!0-9]*) : ;; '
        f"*) printf '%s %s %s\\n' {shlex.quote(TOTAL_MARKER)} {shlex.quote(scope)} "
        f'"$launchforge_total" ;; esac'
    )
