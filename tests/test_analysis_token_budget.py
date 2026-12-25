"""Repository-analysis prompt budget verification.

Covers the Groq 413: `_llm_detection` inlined every manifest body into one
prompt, so a repository with committed lock files requested 27_628 tokens
against an 8000 tokens-per-minute limit and the call failed outright.

No network is used. The Groq client is replaced by a fake that records exactly
what it was handed, and the 413 is simulated with the status code the API
returns -- so the "no 413" claim here is a claim about the size of the request
we build, not about a live API call.

Run with: python tests/test_analysis_token_budget.py
"""
from __future__ import annotations

import json
import sys
import tempfile
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app.repository_analysis as ra

PASSED, FAILED = [], []

# The limit that produced the reported failure, and the reply we must leave room for.
TPM_LIMIT = 8000
RESPONSE_TOKENS = 800


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' — {detail}' if detail else ''}")


def _tokens(text: str) -> int:
    return len(text) // ra._LLM_PROMPT_CHARS_PER_TOKEN


# ── Fixtures ───────────────────────────────────────────────────────────────

def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _npm_lock(entries: int) -> str:
    """A realistic npm lockfile: the payload that used to dominate the prompt.

    Kept under MAX_FILE_BYTES so the analyzer actually reads it -- a lockfile
    bigger than 256 KB is skipped by _read_file and would not reproduce the bug.
    """
    packages = {
        f"node_modules/@scope/pkg-{i}": {
            "version": f"1.{i}.0",
            "resolved": f"https://registry.npmjs.org/@scope/pkg-{i}/-/pkg-{i}-1.{i}.0.tgz",
            "integrity": "sha512-" + "AbCdEf0123456789" * 4,
            "engines": {"node": ">=18"},
        }
        for i in range(entries)
    }
    return json.dumps({"name": "shop", "lockfileVersion": 3, "packages": packages}, indent=2)


def build_large_repo(root: Path, *, ambiguous: bool = False) -> Path:
    """A Next.js app with committed lock files; optionally a second stack too."""
    _write(root, "package.json", json.dumps({
        "name": "shop", "version": "1.0.0", "engines": {"node": ">=20"},
        "scripts": {"build": "next build", "start": "next start -p 3000", "dev": "next dev"},
        "dependencies": {
            "next": "14.2.3", "react": "18.3.1", "react-dom": "18.3.1",
            **{f"lib-{i}": "1.0.0" for i in range(40)},
        },
        "devDependencies": {"typescript": "5.4.5", "eslint": "9.0.0"},
    }, indent=2))
    _write(root, "package-lock.json", _npm_lock(700))
    _write(root, "yarn.lock", "\n".join(
        f'pkg-{i}@^1.0.0:\n  version "1.{i}.0"\n  resolved "https://registry.yarnpkg.com/pkg-{i}"'
        for i in range(1500)
    ))
    _write(root, "Dockerfile",
           'FROM node:20-alpine\nWORKDIR /app\nCOPY . .\n'
           'RUN npm ci && npm run build\nEXPOSE 3000\nCMD ["npm", "start"]\n')
    _write(root, "docker-compose.yml",
           'services:\n  web:\n    build: .\n    ports:\n      - "3000:3000"\n'
           '  db:\n    image: postgres:16\n  cache:\n    image: redis:7\n')
    _write(root, "README.md", "# Shop\n\n" + ("Long prose about the project. " * 500))
    for i in range(300):
        _write(root, f"src/components/Component{i}.tsx", f"export const C{i} = () => <div>{i}</div>;\n")
    _write(root, "src/index.ts", "export * from './app';\n")
    if ambiguous:
        # A second stack in a subpackage: monorepo plus conflicting manifests,
        # which is what drives needs_llm true.
        _write(root, "services/api/pyproject.toml",
               '[project]\nname = "api"\ndependencies = ["fastapi", "uvicorn"]\n')
        _write(root, "services/api/requirements.txt",
               "fastapi\nuvicorn\n" + "\n".join(f"dep-{i}" for i in range(80)))
        _write(root, "services/api/main.py", "app = 1\n")
        _write(root, "services/web/package.json", json.dumps({"name": "web", "dependencies": {"vue": "3.4.0"}}))
    return root


class _Settings:
    groq_api_key = "test-key"
    groq_model = "openai/gpt-oss-120b"
    analysis_timeout_seconds = 30


def _install_fake_groq(recorder: list, *, content: str | None = None, error: Exception | None = None):
    """Replace the groq module with a recorder. _llm_detection imports it lazily."""
    response = types.SimpleNamespace(
        choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=content))]
    )

    class FakeCompletions:
        def create(self, **kwargs):
            recorder.append(kwargs)
            if error is not None:
                raise error
            return response

    class FakeGroq:
        def __init__(self, api_key=None, timeout=None):
            self.chat = types.SimpleNamespace(completions=FakeCompletions())

    sys.modules["groq"] = types.SimpleNamespace(Groq=FakeGroq)


# ── 1. The overflow, and the bound that replaces it ────────────────────────
def test_prompt_is_bounded(root: Path):
    _, context = ra.analyze_rules(root)

    # The old prompt shape, rebuilt from the same context, to prove the fixture
    # is representative of the reported failure rather than a toy.
    old = ("Repository tree:\n" + context["tree"]
           + "\nManifest files:\n" + json.dumps(context["manifests"], ensure_ascii=False)
           + "\nREADME:\n" + context["readme"])
    check("the old prompt shape really did overflow the limit", _tokens(old) > TPM_LIMIT,
          f"~{_tokens(old)} tokens for {len(old):,} chars")

    body = ra._llm_payload(context)
    check("the bounded payload fits under the TPM limit with room for the reply",
          _tokens(body) < TPM_LIMIT - RESPONSE_TOKENS, f"~{_tokens(body)} tokens")
    check("the bounded payload lands in the 4000-6000 target or below",
          _tokens(body) <= 6000, f"~{_tokens(body)} tokens")
    check("the payload honours its char budget", len(body) <= ra._LLM_PROMPT_CHAR_BUDGET,
          f"{len(body):,} of {ra._LLM_PROMPT_CHAR_BUDGET:,}")
    check("the reduction is large", _tokens(body) < _tokens(old) // 4,
          f"{_tokens(old)} -> {_tokens(body)} tokens")

    # The hard slice is a floor, not the mechanism: shedding sections should have
    # kept the body valid JSON.
    try:
        payload = json.loads(body)
        valid = True
    except json.JSONDecodeError:
        payload, valid = {}, False
    check("the payload is still valid JSON, not truncated mid-structure", valid)

    # Lock files: names yes, bodies no.
    check("no lockfile body reaches the model", "registry.npmjs.org" not in body)
    check("no integrity hash reaches the model", "sha512-" not in body)
    check("no yarn.lock body reaches the model", "registry.yarnpkg.com" not in body)
    check("lockfile names are still reported", "package-lock.json" in body)

    # Everything detection actually needs must survive the cut.
    check("node dependencies survive", "next" in payload.get("node_dependencies", []),
          str(payload.get("node_dependencies", [])[:5]))
    check("dev dependencies survive too", "typescript" in payload.get("node_dependencies", []))
    check("npm scripts survive", "build" in (payload.get("npm_scripts") or {}),
          str(payload.get("npm_scripts")))
    check("the engine hint survives", bool(payload.get("node_engines")), str(payload.get("node_engines")))
    docker = json.dumps(payload.get("dockerfile_indicators") or {})
    check("Dockerfile indicators survive", "EXPOSE 3000" in docker, docker[:120])
    check("the Dockerfile base image survives", "node:20-alpine" in docker)
    compose = json.dumps(payload.get("compose_indicators") or {})
    check("compose service images survive", "postgres:16" in compose, compose[:160])
    check("relevant filenames survive", "package.json" in payload.get("manifest_files", []))
    check("an entry point survives in the tree", any(
        p.endswith("src/index.ts") for p in payload.get("tree", [])), str(payload.get("tree", [])[:3]))
    check("the tree is capped", len(payload.get("tree", [])) <= ra._LLM_MAX_TREE_ENTRIES,
          str(len(payload.get("tree", []))))


# ── 2. The rule engine is untouched and runs first ─────────────────────────
def test_rule_engine_first(root: Path):
    detection, context = ra.analyze_rules(root)
    check("the rule engine still detects the framework", detection.framework == "Next.js", detection.framework)
    check("the rule engine still detects the runtime", detection.runtime == "Node.js", detection.runtime)
    check("the rule engine still detects the language", detection.language == "TypeScript", detection.language)
    check("the rule engine still reads the port from the Dockerfile", detection.port == 3000, str(detection.port))
    # Both lock files are committed in this fixture; yarn.lock wins by the existing
    # precedence order, and that order is not something this change touches.
    check("the rule engine still picks the package manager", detection.package_manager == "yarn",
          detection.package_manager)
    check("a confident repository never calls Groq at all", context["needs_llm"] is False,
          f"needs_llm={context['needs_llm']} confidence={detection.confidence}")

    sent: list = []
    _install_fake_groq(sent, content="{}")
    original = ra.get_settings
    ra.get_settings = lambda: _Settings()
    try:
        result, source = ra.analyze_repository_with_source(root)
    finally:
        ra.get_settings = original
    check("the confident path is reported as the rule engine", source == "rule_engine", source)
    check("no Groq request is made for a confident repository", sent == [], f"{len(sent)} calls")
    check("the confident detection is returned intact", result.framework == "Next.js", result.framework)


# ── 3. Ambiguous repositories can still use Groq ───────────────────────────
def test_ambiguous_still_uses_groq(root: Path):
    rules, context = ra.analyze_rules(root)
    check("an ambiguous repository still asks the model", context["needs_llm"] is True,
          f"needs_llm={context['needs_llm']}")

    sent: list = []
    _install_fake_groq(sent, content=json.dumps({
        "runtime": "Node.js", "framework": "Next.js", "language": "TypeScript",
        "package_manager": "npm", "port": 3000, "services": ["postgres", "redis"],
        "confidence": 0.9,
    }))
    original = ra.get_settings
    ra.get_settings = lambda: _Settings()
    try:
        result = ra._llm_detection(context, rules)
    finally:
        ra.get_settings = original

    check("the model verdict is used when it answers", result.framework == "Next.js", result.framework)
    check("the model verdict keeps its services", result.services == ["postgres", "redis"], str(result.services))
    check("exactly one request is made", len(sent) == 1, f"{len(sent)} calls")

    prompt = sent[0]["messages"][-1]["content"]
    system = sent[0]["messages"][0]["content"]
    total = _tokens(prompt) + _tokens(system) + sent[0]["max_tokens"]
    check("what Groq actually receives is bounded", _tokens(prompt) < TPM_LIMIT - RESPONSE_TOKENS,
          f"~{_tokens(prompt)} tokens")
    check("prompt plus reply stays under the TPM limit", total < TPM_LIMIT, f"~{total} tokens")
    check("no lockfile body reaches Groq", "registry.npmjs.org" not in prompt)
    check("the model is still told to answer in strict JSON", "STRICT JSON ONLY" in prompt)
    check("the response format is still pinned", sent[0]["response_format"] == {"type": "json_object"})
    check("the model is unchanged", sent[0]["model"] == "openai/gpt-oss-120b", sent[0]["model"])
    # Both stacks must still be visible or the model cannot adjudicate the ambiguity.
    check("the python side is visible to the model", "fastapi" in prompt)
    check("the second package is visible to the model", "services/web/package.json" in prompt)


# ── 4. A 413 keeps the rule-engine result ──────────────────────────────────
def test_413_retains_rule_engine(root: Path):
    rules, context = ra.analyze_rules(root)

    class RequestTooLarge(Exception):
        status_code = 413

    sent: list = []
    _install_fake_groq(sent, error=RequestTooLarge(
        "Request too large for model `openai/gpt-oss-120b`: Requested 27628 tokens, TPM limit 8000"))
    original = ra.get_settings
    ra.get_settings = lambda: _Settings()
    try:
        result = ra._llm_detection(context, rules)
    finally:
        ra.get_settings = original

    check("a 413 returns the rule-engine result unchanged",
          result.model_dump() == rules.model_dump(), str(result.model_dump())[:120])
    check("a 413 does not raise into the caller", isinstance(result, ra.Detection))
    check("a 413 is not retried in a loop", len(sent) == 1, f"{len(sent)} calls")


# ── 5. Groq unavailable: deployment continues ──────────────────────────────
def test_groq_unavailable(root: Path):
    class NoKey:
        groq_api_key = ""
        groq_model = "openai/gpt-oss-120b"
        analysis_timeout_seconds = 30

    sent: list = []
    _install_fake_groq(sent, content="{}")
    original = ra.get_settings
    ra.get_settings = lambda: NoKey()
    try:
        detection, source = ra.analyze_repository_with_source(root)
    finally:
        ra.get_settings = original

    check("without a key the rule engine is the source", source == "rule_engine", source)
    check("without a key no request is attempted", sent == [], f"{len(sent)} calls")
    check("without a key a usable detection is still produced",
          detection.framework in {"Next.js", "unknown"} and detection.runtime == "Node.js",
          f"{detection.framework}/{detection.runtime}")

    # A transport failure is the other unavailability: same graceful outcome.
    rules, context = ra.analyze_rules(root)
    _install_fake_groq(sent, error=OSError("connection reset"))
    ra.get_settings = lambda: _Settings()
    try:
        result = ra._llm_detection(context, rules)
    finally:
        ra.get_settings = original
    check("a transport failure retains the rule-engine result",
          result.model_dump() == rules.model_dump())


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="token-budget-") as tmp:
        plain = build_large_repo(Path(tmp) / "plain")
        ambiguous = build_large_repo(Path(tmp) / "ambiguous", ambiguous=True)

        test_prompt_is_bounded(plain)
        test_rule_engine_first(plain)
        test_ambiguous_still_uses_groq(ambiguous)
        test_413_retains_rule_engine(ambiguous)
        test_groq_unavailable(plain)

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All repository-analysis token-budget checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
