"""Part D.2 - deployment artifact generation.

Generation is template-first and non-destructive:

* an artifact already committed to the repository is reused, never overwritten;
* a missing artifact is rendered from an internal template;
* the LLM is consulted only when no internal template covers the stack.

Templates are pure string builders.  They never read the repository, and the
paths they reference are planning values only.
"""
from __future__ import annotations

import json
import logging
import re
import shlex
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    from .config import get_settings
    from .deployment_models import (
        ArtifactKind, ArtifactSource, ArtifactStatus, GeneratedArtifact,
        DeploymentStrategy, ResourceAssignment, StrategySelection,
    )
    from .deployment_resources import system_identity
    from .deployment_strategy import ARTIFACT_LABELS, ARTIFACT_PATHS, find_existing_artifacts
    from .deployment_validation import validate_artifact
    from .entrypoint_discovery import is_assumed_default_start, start_command_for
    from .runtime_matrix import is_unsafe_start_command, launcher_script, normalize_runtimes
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from deployment_models import (
        ArtifactKind, ArtifactSource, ArtifactStatus, GeneratedArtifact,
        DeploymentStrategy, ResourceAssignment, StrategySelection,
    )
    from deployment_resources import system_identity
    from deployment_strategy import ARTIFACT_LABELS, ARTIFACT_PATHS, find_existing_artifacts
    from deployment_validation import validate_artifact
    from entrypoint_discovery import is_assumed_default_start, start_command_for
    from runtime_matrix import is_unsafe_start_command, launcher_script, normalize_runtimes

logger = logging.getLogger(__name__)

MAX_EXISTING_ARTIFACT_BYTES = 64 * 1024

ARTIFACT_LANGUAGES: dict[ArtifactKind, str] = {
    ArtifactKind.DOCKERFILE: "dockerfile",
    ArtifactKind.DOCKER_COMPOSE: "yaml",
    ArtifactKind.CADDYFILE: "caddyfile",
    ArtifactKind.NGINX_CONF: "nginx",
    ArtifactKind.SYSTEMD_SERVICE: "ini",
    ArtifactKind.PROCFILE: "text",
}


class TemplateContext:
    """Everything a template needs, resolved once per plan."""

    def __init__(self, detection: dict[str, Any], resources: ResourceAssignment, strategy: DeploymentStrategy, inventory: Iterable[str] = ()):
        self.detection = detection
        self.resources = resources
        self.strategy = strategy
        self.inventory = {str(p).replace("\\", "/") for p in inventory}
        # A detection may name several runtimes in one string ("java 21, node.js").
        # Templates are keyed by a single runtime, so the *primary* one - the one
        # that will actually serve HTTP - selects the template. The others are
        # build-time ecosystems; they are installed and built, never supervised.
        self.runtimes = normalize_runtimes(detection)
        primary = self.runtimes.primary
        self.runtime = primary.id if primary else str(detection.get("runtime") or "unknown").strip().lower()
        self.language = str(detection.get("language") or "unknown").strip().lower()
        self.framework = str(detection.get("framework") or "unknown").strip()
        self.package_manager = str(detection.get("package_manager") or "unknown").strip().lower()
        self.build_cmd = (detection.get("build_cmd") or "").strip() or None
        self.services = [str(s).strip().lower() for s in detection.get("services") or []]
        self.port = resources.app_port
        self.health = resources.health_check_path or "/"
        self.slug = resources.app_slug
        # A start command generated at planning time cannot reference a build
        # artifact: the build has not run yet, and its filename carries a version.
        # An unsafe detected command is refused here and replaced with one that
        # resolves the artifact on the server at start time.
        detected = (detection.get("start_cmd") or "").strip()
        self.start_cmd_rejected = is_unsafe_start_command(detected)
        # Brace $PORT/$HOST in the generated artifacts: systemd substitutes
        # them only as whole words, so a detected "caddy ... --listen :$PORT"
        # or "uvicorn --port=$PORT" would reach the app literally. The
        # user's own files are never rewritten - only generated artifacts.
        detected = re.sub(r"\$(PORT|HOST)\b", r"${\1}", detected)
        # A discovered entrypoint beats the hardcoded guesses analysis used
        # to emit (uvicorn app.main:app, flask --app app, node server.js):
        # plans persisted before entrypoint discovery can still carry the
        # guess as start_cmd alongside the real entrypoint.  An explicit
        # command (scripts.start, custom flags) is not a guess and is kept.
        entrypoint_cmd = self._entrypoint_start()
        if entrypoint_cmd and detected and is_assumed_default_start(detected) \
                and detected != entrypoint_cmd:
            detected = entrypoint_cmd
            self.start_cmd_rejected = is_unsafe_start_command(detected)
        self.start_cmd = detected if (detected and not self.start_cmd_rejected) else self._safe_start()

    def _entrypoint_start(self) -> str:
        """Validated start command from detection.entrypoint, or ""."""
        entrypoint = self.detection.get("entrypoint")
        if not isinstance(entrypoint, dict):
            return ""
        try:
            return start_command_for(entrypoint)
        except Exception:
            logger.exception("Invalid detection entrypoint; ignoring it")
            return ""

    @property
    def uses_launcher(self) -> bool:
        """True when the start command must be resolved from the built artifact."""
        return launcher_script(self.runtimes) is not None

    @property
    def launcher_path(self) -> str:
        """Release-relative path of the generated launcher."""
        return "deploy/start.sh"

    def _safe_start(self) -> str:
        # A compiled primary runtime starts through the launcher the execution
        # phase writes once the artifact exists and has been verified.
        if self.uses_launcher:
            return f"sh {self.launcher_path}"
        return self._fallback_start()

    def _fallback_start(self) -> str:
        # The entrypoint analysis actually discovered in the repository
        # always beats the per-runtime hardcoded defaults below (which
        # assume app.main:app / server.js and crash-loop other layouts).
        entrypoint_cmd = self._entrypoint_start()
        if entrypoint_cmd:
            return entrypoint_cmd
        defaults = {
            "node.js": "node server.js",
            "python": "python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT}",
            "go": "./app",
            "java": "java -jar app.jar",
            "php": "php -S 0.0.0.0:${PORT} -t public",
            "ruby": "bundle exec rackup --host 0.0.0.0 --port ${PORT}",
            ".net": "dotnet app.dll",
            "rust": "./app",
            "static": "caddy file-server --listen :${PORT}" + (f" --root {str(detection_root).strip(chr(47))}" if (detection_root:=str(self.detection.get('static_output_dir') or self.resources.static_output_dir or '')) and str(detection_root).strip('/') not in {'', '.'} else ""),
        }
        if self.framework.lower() in {"react", "vue", "angular", "svelte"}:
            out = str(self.detection.get("static_output_dir") or self.resources.static_output_dir or "dist").strip("/")
            # Allow a safe nested build output (monorepo frontend/dist);
            # anything with traversal/absolute/shell characters falls back.
            if not out or ".." in out.split("/") or any(
                    ch in out for ch in " \t;|&$`'\"\\"):
                out = "dist"
            return f"caddy file-server --listen :${{PORT}} --root {out}"
        if self.framework.lower() == "flask":
            return "python -m flask --app app run --host 0.0.0.0 --port ${PORT}"
        return defaults.get(self.runtime, "./start")


def _exec_form(command: str) -> str:
    """Render a CMD/ENTRYPOINT argument vector, falling back to a shell wrapper."""
    if "$" in command or any(token in command for token in ("&&", "||", "|", ">", "<", ";")):
        return json.dumps(["sh", "-c", command])
    try:
        parts = shlex.split(command)
    except ValueError:
        parts = []
    return json.dumps(parts) if parts else json.dumps(["sh", "-c", command])


def _wget_probe(port: int, path: str) -> str:
    return f"wget --quiet --spider http://127.0.0.1:{port}{path} || exit 1"


def _curl_probe(port: int, path: str) -> str:
    return f"curl --fail --silent --show-error http://127.0.0.1:{port}{path} || exit 1"


# ── Dockerfile templates ───────────────────────────────────────────────────

def _dockerfile_node(ctx: TemplateContext) -> str:
    install = {
        "pnpm": "corepack enable && pnpm install --frozen-lockfile",
        "yarn": "corepack enable && yarn install --frozen-lockfile",
    }.get(ctx.package_manager, "npm install --no-audit --no-fund")
    prune = {
        "pnpm": "corepack enable && pnpm prune --prod",
        "yarn": "corepack enable && yarn workspaces focus --production || true",
    }.get(ctx.package_manager, "npm prune --omit=dev")
    build_line = f"RUN {ctx.build_cmd}\n" if ctx.build_cmd else ""
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for {ctx.framework}.
FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json pnpm-lock.yaml* yarn.lock* ./
RUN {install}
COPY . .
{build_line}
FROM node:20-alpine AS runtime
ENV NODE_ENV=production \\
    PORT={ctx.port}
WORKDIR /app
COPY --from=builder /app ./
RUN {prune} \\
 && addgroup --system app \\
 && adduser --system --ingroup app app \\
 && chown -R app:app /app
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \\
  CMD {_wget_probe(ctx.port, ctx.health)}
CMD {_exec_form(ctx.start_cmd)}
"""


def _dockerfile_python(ctx: TemplateContext) -> str:
    copy_manifest, install = {
        "poetry": ("pyproject.toml poetry.lock* ./", "pip install --no-cache-dir poetry && poetry config virtualenvs.create false && poetry install --only main --no-interaction --no-ansi"),
        "pipenv": ("Pipfile Pipfile.lock* ./", "pip install --no-cache-dir pipenv && pipenv install --deploy --system"),
        "pip": ("requirements.txt ./", "pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r requirements.txt"),
    }.get(ctx.package_manager, ("requirements.txt* pyproject.toml* ./", "pip install --no-cache-dir --upgrade pip && (pip install --no-cache-dir -r requirements.txt || pip install --no-cache-dir .)"))
    build_line = f"RUN {ctx.build_cmd}\n" if ctx.build_cmd else ""
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for {ctx.framework}.
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1 \\
    PIP_NO_CACHE_DIR=1 \\
    PORT={ctx.port}
WORKDIR /app
RUN apt-get update \\
 && apt-get install --no-install-recommends -y curl \\
 && rm -rf /var/lib/apt/lists/*
COPY {copy_manifest}
RUN {install}
COPY . .
{build_line}RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \\
 && chown -R app:app /app
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
CMD {_exec_form(ctx.start_cmd)}
"""


def _dockerfile_go(ctx: TemplateContext) -> str:
    build = ctx.build_cmd or "CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o /out/app ."
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for a Go service.
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN {build}

FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates wget \\
 && adduser -S -u 10001 app
WORKDIR /app
COPY --from=builder /out/app /app/app
ENV PORT={ctx.port}
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \\
  CMD {_wget_probe(ctx.port, ctx.health)}
ENTRYPOINT ["/app/app"]
"""


def _dockerfile_java(ctx: TemplateContext) -> str:
    gradle = any(p.endswith("build.gradle") or p.endswith("build.gradle.kts") for p in ctx.inventory)
    if gradle:
        builder = "gradle:8-jdk21 AS builder"
        build = ctx.build_cmd or "gradle --no-daemon clean bootJar"
        artifact = "/src/build/libs/*.jar"
    else:
        builder = "maven:3.9-eclipse-temurin-21 AS builder"
        build = ctx.build_cmd or "mvn -B -DskipTests package"
        artifact = "/src/target/*.jar"
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for {ctx.framework}.
FROM {builder}
WORKDIR /src
COPY . .
RUN {build}

FROM eclipse-temurin:21-jre AS runtime
RUN apt-get update \\
 && apt-get install --no-install-recommends -y curl \\
 && rm -rf /var/lib/apt/lists/* \\
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app
WORKDIR /app
COPY --from=builder {artifact} /app/app.jar
ENV PORT={ctx.port} \\
    JAVA_OPTS="-XX:MaxRAMPercentage=75"
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar"]
"""


def _dockerfile_php(ctx: TemplateContext) -> str:
    document_root = "public" if ctx.framework.lower() == "laravel" else "."
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for {ctx.framework}.
FROM php:8.3-cli AS runtime
RUN apt-get update \\
 && apt-get install --no-install-recommends -y curl git unzip libzip-dev libpq-dev \\
 && docker-php-ext-install pdo pdo_mysql pdo_pgsql zip opcache \\
 && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
WORKDIR /app
COPY composer.json composer.lock* ./
RUN composer install --no-dev --no-scripts --no-autoloader --no-interaction --prefer-dist
COPY . .
RUN composer dump-autoload --optimize --no-dev \\
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \\
 && chown -R app:app /app
ENV PORT={ctx.port}
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
CMD ["php", "-S", "0.0.0.0:{ctx.port}", "-t", "{document_root}"]
"""


def _dockerfile_ruby(ctx: TemplateContext) -> str:
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for a Ruby service.
FROM ruby:3.3-slim AS runtime
RUN apt-get update \\
 && apt-get install --no-install-recommends -y build-essential curl libpq-dev \\
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Gemfile Gemfile.lock* ./
RUN bundle config set --local without development:test \\
 && bundle install --jobs 4 --retry 3
COPY . .
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \\
 && chown -R app:app /app
ENV PORT={ctx.port} \\
    RACK_ENV=production \\
    RAILS_ENV=production
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
CMD {_exec_form(ctx.start_cmd)}
"""


def _dockerfile_dotnet(ctx: TemplateContext) -> str:
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for {ctx.framework}.
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS builder
WORKDIR /src
COPY . .
RUN dotnet restore \\
 && dotnet publish -c Release -o /out --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime
RUN apt-get update \\
 && apt-get install --no-install-recommends -y curl \\
 && rm -rf /var/lib/apt/lists/* \\
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app
WORKDIR /app
COPY --from=builder /out ./
ENV ASPNETCORE_URLS=http://0.0.0.0:{ctx.port} \\
    PORT={ctx.port}
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
ENTRYPOINT ["sh", "-c", "exec dotnet $(ls /app/*.dll | head -n 1)"]
"""


def _dockerfile_rust(ctx: TemplateContext) -> str:
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for a Rust service.
FROM rust:1.79-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \\
 && apt-get install --no-install-recommends -y ca-certificates curl \\
 && rm -rf /var/lib/apt/lists/* \\
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app
WORKDIR /app
COPY --from=builder /src/target/release/ /app/
ENV PORT={ctx.port}
USER app
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \\
  CMD {_curl_probe(ctx.port, ctx.health)}
CMD {_exec_form(ctx.start_cmd)}
"""


def _dockerfile_static(ctx: TemplateContext) -> str:
    build_line = f"RUN {ctx.build_cmd}\n" if ctx.build_cmd else ""
    return f"""# syntax=docker/dockerfile:1
# Generated by LaunchForge deployment planning for a static site.
FROM nginx:1.27-alpine AS runtime
{build_line}COPY . /usr/share/nginx/html
RUN printf 'server {{\\n  listen {ctx.port};\\n  root /usr/share/nginx/html;\\n  index index.html;\\n  location / {{ try_files $uri $uri/ /index.html; }}\\n}}\\n' > /etc/nginx/conf.d/default.conf \\
 && sed -i 's/user  nginx;//' /etc/nginx/nginx.conf
EXPOSE {ctx.port}
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \\
  CMD {_wget_probe(ctx.port, ctx.health)}
CMD ["nginx", "-g", "daemon off;"]
"""


DOCKERFILE_TEMPLATES: dict[str, Callable[[TemplateContext], str]] = {
    "node.js": _dockerfile_node, "nodejs": _dockerfile_node, "node": _dockerfile_node,
    "python": _dockerfile_python,
    "go": _dockerfile_go, "golang": _dockerfile_go,
    "java": _dockerfile_java, "kotlin": _dockerfile_java, "scala": _dockerfile_java,
    "php": _dockerfile_php,
    "ruby": _dockerfile_ruby,
    ".net": _dockerfile_dotnet, "dotnet": _dockerfile_dotnet,
    "rust": _dockerfile_rust,
    "static": _dockerfile_static,
}


def _template_dockerfile(ctx: TemplateContext) -> str | None:
    builder = DOCKERFILE_TEMPLATES.get(ctx.runtime) or DOCKERFILE_TEMPLATES.get(ctx.language)
    return builder(ctx) if builder else None


# ── Compose template ───────────────────────────────────────────────────────

def _compose_backing_service(name: str, slug: str, networks: list[str]) -> str | None:
    network_block = "\n".join(f"      - {net}" for net in networks)
    if name == "postgres":
        return f"""  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${{POSTGRES_DB:-{slug}}}
      POSTGRES_USER: ${{POSTGRES_USER:-{slug}}}
      POSTGRES_PASSWORD: ${{POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}}
    volumes:
      - {slug}-postgres:/var/lib/postgresql/data
    networks:
{network_block}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${{POSTGRES_USER:-{slug}}}"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 20s
"""
    if name == "mysql":
        return f"""  mysql:
    image: mysql:8.4
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: ${{MYSQL_DATABASE:-{slug}}}
      MYSQL_USER: ${{MYSQL_USER:-{slug}}}
      MYSQL_PASSWORD: ${{MYSQL_PASSWORD:?MYSQL_PASSWORD is required}}
      MYSQL_ROOT_PASSWORD: ${{MYSQL_ROOT_PASSWORD:?MYSQL_ROOT_PASSWORD is required}}
    volumes:
      - {slug}-mysql:/var/lib/mysql
    networks:
{network_block}
    healthcheck:
      test: ["CMD-SHELL", "mysqladmin ping -h 127.0.0.1 --silent"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 30s
"""
    if name == "redis":
        return f"""  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["redis-server", "--appendonly", "yes"]
    volumes:
      - {slug}-redis:/data
    networks:
{network_block}
    healthcheck:
      test: ["CMD-SHELL", "redis-cli ping | grep -q PONG"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 10s
"""
    if name == "mongodb":
        return f"""  mongodb:
    image: mongo:7
    restart: unless-stopped
    environment:
      MONGO_INITDB_DATABASE: ${{MONGO_INITDB_DATABASE:-{slug}}}
    volumes:
      - {slug}-mongodb:/data/db
    networks:
{network_block}
    healthcheck:
      test: ["CMD-SHELL", "mongosh --quiet --eval 'db.adminCommand({{ping:1}})'"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 20s
"""
    return None


def _template_compose(ctx: TemplateContext) -> str:
    res = ctx.resources
    networks = res.networks or ["launchforge-edge"]
    network_block = "\n".join(f"      - {net}" for net in networks)
    backing = [name for name in ("postgres", "mysql", "mongodb", "redis") if name in ctx.services]
    depends = ""
    if backing:
        depends = "    depends_on:\n" + "".join(
            f"      {name}:\n        condition: service_healthy\n" for name in backing
        )
    app_volume = next((v for v in res.volumes if v.name == f"{res.app_slug}-data"), None)
    app_volume_block = f"    volumes:\n      - {app_volume.name}:{app_volume.target}\n" if app_volume else ""
    services_block = "".join(
        block for block in (_compose_backing_service(name, res.app_slug, networks) for name in backing) if block
    )
    volume_names = [f"{res.app_slug}-data"] + [f"{res.app_slug}-{name}" for name in backing]
    volumes_block = "\n".join(f"  {name}:" for name in dict.fromkeys(volume_names))
    networks_block = "\n".join(f"  {net}:\n    driver: bridge" for net in networks)
    return f"""# Generated by LaunchForge deployment planning for {ctx.framework}.
name: {res.app_slug}

services:
  app:
    build:
      context: .
      dockerfile: Dockerfile
    image: {res.image_name}
    container_name: {res.container_name}
    restart: unless-stopped
    env_file:
      - {res.env_file_path}
    environment:
      PORT: "{ctx.port}"
    ports:
      - "{res.host_port}:{ctx.port}"
    networks:
{network_block}
{app_volume_block}    healthcheck:
      test: ["CMD-SHELL", "{_wget_probe(ctx.port, ctx.health)}"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 30s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
{depends}{services_block}
networks:
{networks_block}

volumes:
{volumes_block}
"""


# ── Reverse proxy templates ────────────────────────────────────────────────

def _template_caddyfile(ctx: TemplateContext) -> str:
    res = ctx.resources
    host = str(res.reverse_proxy_host or "").strip()
    # IP deployments use a non-public *.apps.local name: a bare hostname
    # site address makes Caddy attempt ACME/TLS for a name that can never
    # validate, which poisons the journal with tls errors and can block
    # health. http:// forces plain HTTP; the verified live link is the
    # direct IP:port URL. Real public domains keep automatic HTTPS.
    public = "." in host and not host.endswith((".local", ".localhost", ".internal"))
    site = host if public else f"http://{host}"
    hsts = '\t\tStrict-Transport-Security "max-age=31536000; includeSubDomains"\n' if public else ""
    return f"""# Generated by LaunchForge deployment planning.
{site} {{
\tencode zstd gzip

\theader {{
{hsts}
\t\tX-Content-Type-Options nosniff
\t\tX-Frame-Options DENY
\t\tReferrer-Policy strict-origin-when-cross-origin
\t\t-Server
\t}}

\treverse_proxy 127.0.0.1:{res.host_port} {{
\t\thealth_uri {ctx.health}
\t\thealth_interval 15s
\t\thealth_timeout 5s
\t\ttransport http {{
\t\t\tdial_timeout 5s
\t\t}}
\t}}

\tlog {{
\t\toutput file /var/log/caddy/{res.app_slug}.log
\t\tformat json
\t}}
}}
"""


def _template_nginx(ctx: TemplateContext) -> str:
    res = ctx.resources
    return f"""# Generated by LaunchForge deployment planning.
upstream {res.app_slug}_upstream {{
    server 127.0.0.1:{res.host_port} max_fails=3 fail_timeout=15s;
    keepalive 16;
}}

server {{
    listen 80;
    server_name {res.reverse_proxy_host};

    client_max_body_size 25m;
    proxy_read_timeout 60s;
    proxy_send_timeout 60s;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;

    access_log /var/log/nginx/{res.app_slug}.access.log;
    error_log  /var/log/nginx/{res.app_slug}.error.log warn;

    location / {{
        proxy_pass http://{res.app_slug}_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }}

    location = /nginx-health {{
        access_log off;
        return 200 "ok\\n";
    }}
}}
"""


def _template_systemd(ctx: TemplateContext) -> str:
    res = ctx.resources
    # A compiled runtime cannot have its command written now: the artifact does not
    # exist until the build runs, and its filename carries a version. The unit
    # points at the launcher the execution phase generates after it has verified
    # the artifact. Every other runtime keeps the direct ExecStart it has always had.
    if ctx.uses_launcher:
        exec_start = f"/bin/sh {res.release_directory}/{ctx.launcher_path}"
    else:
        exec_start = f"/usr/bin/env {ctx.start_cmd}"
    # service_name is the deterministic, collision-safe identifier (launchforge-{slug}).
    # User/Group are the derived system identity (<=32 chars: Linux usernames
    # cannot be longer, and long repo names made useradd fail with exit 6) so
    # every project's service runs under its own system user.
    # The unit pins the concrete release directory, never the `current`
    # symlink: `current` is only repointed at ACTIVATE_RELEASE, after the
    # health check, so on a first deployment it does not exist yet when the
    # unit installs/starts (LAUNCHFORGE_WORKDIR_MISSING), and on a redeploy
    # it still points at the previous release, which would silently run the
    # old code. `current` remains the promotion/bookkeeping pointer updated
    # after health passes; rollback reinstalls the previous release's unit.
    identity = res.service_user or system_identity(res.service_name)
    return f"""# Generated by LaunchForge deployment planning.
[Unit]
Description={ctx.framework} application {res.service_name} managed by LaunchForge
Documentation=https://github.com
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={identity}
Group={identity}
WorkingDirectory={res.release_directory}
EnvironmentFile=-{res.env_file_path}
Environment=PORT={res.host_port}
Environment=NODE_ENV=production
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
TimeoutStartSec=90
TimeoutStopSec=30
KillSignal=SIGTERM
KillMode=mixed
StandardOutput=journal
StandardError=journal
SyslogIdentifier={res.service_name}
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
"""


# ── Procfile template ──────────────────────────────────────────────────────

def _template_procfile(ctx: TemplateContext) -> str:
    lines = [f"web: {ctx.start_cmd}"]
    if ctx.build_cmd:
        lines.insert(0, f"release: {ctx.build_cmd}")
    return "\n".join(lines) + "\n"


TEMPLATES: dict[ArtifactKind, Callable[[TemplateContext], str | None]] = {
    ArtifactKind.DOCKERFILE: _template_dockerfile,
    ArtifactKind.DOCKER_COMPOSE: _template_compose,
    ArtifactKind.CADDYFILE: _template_caddyfile,
    ArtifactKind.NGINX_CONF: _template_nginx,
    ArtifactKind.SYSTEMD_SERVICE: _template_systemd,
    ArtifactKind.PROCFILE: _template_procfile,
}


# ── LLM fallback (only when no template matched) ───────────────────────────

def _llm_artifact(kind: ArtifactKind, ctx: TemplateContext) -> str | None:
    settings = get_settings()
    if not settings.deployment_artifact_llm_enabled or not settings.groq_api_key.strip():
        logger.warning("No template for %s and the LLM fallback is unavailable", kind.value)
        return None
    try:
        from groq import Groq

        client = Groq(api_key=settings.groq_api_key.strip(), timeout=settings.analysis_timeout_seconds)
        prompt = (
            f"Produce a production-ready {ARTIFACT_LABELS[kind]} and return the file contents only, with no "
            "markdown fences and no commentary. Requirements: expose a start command, listen on port "
            f"{ctx.port}, define a health check on {ctx.health}, run as a non-root user, and set a restart "
            "policy where the format supports one. Never include secrets or destructive shell commands.\n"
            f"Runtime: {ctx.runtime}\nLanguage: {ctx.language}\nFramework: {ctx.framework}\n"
            f"Package manager: {ctx.package_manager}\nBuild command: {ctx.build_cmd or 'none'}\n"
            f"Start command: {ctx.start_cmd}\nBacking services: {', '.join(ctx.services) or 'none'}"
        )
        response = client.chat.completions.create(
            model=settings.groq_model,
            messages=[
                {"role": "system", "content": "You are a deployment artifact generator. Output raw file contents only."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            max_tokens=1600,
        )
        content = (response.choices[0].message.content or "").strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[-1]
            content = content.rsplit("```", 1)[0]
        return content.strip() + "\n" if content.strip() else None
    except Exception:
        logger.exception("LLM artifact fallback failed for %s", kind.value)
        return None


# ── Existing artifact collection ───────────────────────────────────────────

def collect_existing_artifacts(root: Path, inventory: Iterable[str]) -> dict[str, str]:
    """Read the bounded contents of deployment files already in the checkout.

    This runs against the checkout Part C already produced; it never clones or
    re-analyzes anything.
    """
    contents: dict[str, str] = {}
    for kind, relative in find_existing_artifacts(inventory).items():
        path = root / relative
        try:
            if not path.is_file() or path.stat().st_size > MAX_EXISTING_ARTIFACT_BYTES:
                continue
            contents[relative] = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeError):
            logger.warning("Could not read existing deployment artifact %s", relative)
    return contents


# ── Generator ──────────────────────────────────────────────────────────────

def generate_artifacts(
    selection: StrategySelection,
    detection: dict[str, Any],
    resources: ResourceAssignment,
    inventory: Iterable[str] = (),
    existing_contents: dict[str, str] | None = None,
) -> list[GeneratedArtifact]:
    """Reuse every committed artifact and render only the missing ones."""
    inventory = list(inventory or [])
    existing_contents = existing_contents or {}
    existing_paths = find_existing_artifacts(inventory)
    ctx = TemplateContext(detection, resources, selection.strategy, inventory)
    artifacts: list[GeneratedArtifact] = []

    for kind in selection.required_artifacts:
        language = ARTIFACT_LANGUAGES.get(kind, "text")
        if kind in existing_paths:
            path = existing_paths[kind]
            content = existing_contents.get(path)
            artifact = GeneratedArtifact(
                kind=kind, path=path, status=ArtifactStatus.REUSED, source=ArtifactSource.EXISTING,
                content=content, size_bytes=len(content.encode("utf-8")) if content else 0,
                language=language,
                note=f"Reused the committed {ARTIFACT_LABELS[kind]}; it was not modified.",
            )
            if content is not None:
                artifact.validation = validate_artifact(kind, path, content)
            artifacts.append(artifact)
            continue

        path = ARTIFACT_PATHS[kind]
        if kind is ArtifactKind.SYSTEMD_SERVICE:
            path = f"deploy/{resources.app_slug}.service"

        content = None
        source = ArtifactSource.UNAVAILABLE
        note = ""
        try:
            content = TEMPLATES[kind](ctx)
        except Exception:
            logger.exception("Artifact template failed for %s", kind.value)
            content = None
        if content:
            source = ArtifactSource.TEMPLATE
            note = f"Rendered from the internal {ARTIFACT_LABELS[kind]} template."
        else:
            content = _llm_artifact(kind, ctx)
            if content:
                source = ArtifactSource.LLM
                note = f"No internal template covers {ctx.runtime}; generated by the LLM fallback."
            else:
                note = f"No template or fallback could produce a {ARTIFACT_LABELS[kind]} for {ctx.runtime}."

        validation = validate_artifact(kind, path, content) if content else None
        artifacts.append(GeneratedArtifact(
            kind=kind, path=path,
            status=ArtifactStatus.GENERATED if content else ArtifactStatus.FAILED,
            source=source, content=content,
            size_bytes=len(content.encode("utf-8")) if content else 0,
            language=language, note=note, validation=validation,
        ))
    return artifacts
