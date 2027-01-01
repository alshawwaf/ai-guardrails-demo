# The image for AI Guardrails Playground. Two rules keep the lab installer working:
# - The first FROM names the image literally (scripts/lab_install.sh reads it).
# - No BuildKit-only syntax (RUN --mount, COPY --chmod, heredocs): Ubuntu's
#   docker.io package builds this file with the classic builder.
# scripts/check_deploy_config.py checks both.
FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

WORKDIR /app

# The security fixes Debian made since the base image, and curl for the health check.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Extra CA certificates from certs/*.crt, for example the outbound CA of a
# gateway that inspects this machine's HTTPS traffic (certs/README.md). This
# only adds trust: certificate checks stay on.
COPY certs/ /usr/local/share/ca-certificates/extra/
RUN find /usr/local/share/ca-certificates/extra -type f ! -name '*.crt' -delete \
    && update-ca-certificates
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# Exact versions with hashes (make lock). --no-deps because the lock files are complete,
# and hold newer versions of two packages than others ask for (requirements-overrides.txt).
# The CPU build of torch gets a layer of its own: it is by far the largest download.
COPY requirements-torch.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements-torch.txt

COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements.txt

# Absolute paths, so the data folders do not depend on where the code runs from.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    APP_PORT=9000 \
    INSTANCE_DIR=/app/instance \
    LOGS_DIR=/app/logs \
    BACKUP_DIR=/app/backups \
    AIGUARD_HOME=/app/logs/aiguard \
    HF_HOME=/app/models_cache \
    OLLAMA_API_URL=http://host.docker.internal:11434

# The app runs as this user. It owns the data folders only, so it cannot change
# its own code. An empty named volume takes its owner and mode from these folders.
RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --create-home --shell /usr/sbin/nologin app \
    && install -d -o app -g app -m 0700 instance logs backups models_cache

COPY . .
# Files keep the mode they have on the computer that builds. With a strict umask there,
# only root could read the code, so open what is closed.
RUN find . -path ./instance -prune -o -path ./logs -prune -o -path ./backups -prune -o -path ./models_cache -prune \
      -o \( ! -perm -o=r -o -type d ! -perm -o=x \) -exec chmod a+rX {} + \
    && chmod 0755 scripts/*.sh

# The commit this image was built from (.github/workflows/ci.yml).
ARG GIT_SHA=dev
ENV APP_VERSION=$GIT_SHA
LABEL org.opencontainers.image.revision=$GIT_SHA \
      org.opencontainers.image.source=https://github.com/alshawwaf/ai-guardrails-demo

USER app
EXPOSE 9000

# The first start can take a while on a small machine.
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${APP_PORT:-9000}/health" || exit 1

CMD ["./scripts/entrypoint.sh"]
