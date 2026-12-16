# Build from the repository root: docker build -f scanner-worker/Dockerfile .
# Trivy v0.77.0 ships Go 1.27.4 and x/net 0.62.0. Rebuild the same release
# with the security updates until upstream ships both fixes.
FROM golang:1.27.5 AS trivy-build
WORKDIR /src
ADD --checksum=sha256:ddcc9afd174672a7eabb56c2233f374faffdf1af8800ee4e2cf8dcc38a16501b \
    https://codeload.github.com/aquasecurity/trivy/tar.gz/4443afacf0ed5869ea54462418ba06d9aaecdc0d /tmp/trivy.tar.gz
RUN tar -xzf /tmp/trivy.tar.gz --strip-components=1 \
    && go mod edit -require=golang.org/x/net@v0.64.0 \
    && CGO_ENABLED=0 go build -mod=mod -trimpath \
        -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0+patched.1" \
        -o /out/trivy ./cmd/trivy

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY shared/ shared/
COPY scanner-worker/ scanner-worker/
RUN pip install --target /tmp/build-tools uv==0.13.16 \
    && /tmp/build-tools/bin/uv pip install --system --no-cache \
        --override scanner-worker/overrides.txt ./shared ./scanner-worker \
    && rm -rf /tmp/build-tools

# Semgrep keeps settings under $HOME; Trivy keeps its vulnerability DB in a cache volume.
RUN useradd --system --uid 10001 --create-home --home-dir /home/scanner scanner \
    && mkdir -p /var/cache/trivy \
    && chown scanner /var/cache/trivy
ENV HOME=/home/scanner \
    TRIVY_CACHE_DIR=/var/cache/trivy
USER 10001

COPY --from=trivy-build /out/trivy /usr/local/bin/trivy
# Exercise the same entry points that the worker runs, under its runtime UID.
RUN semgrep scan --version && trivy --version

HEALTHCHECK NONE
CMD ["python", "-m", "worker.main"]
