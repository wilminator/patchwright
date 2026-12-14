# syntax=docker/dockerfile:1
#
# Patchwright image: ghcr.io/wilminator/patchwright
#
# Three build stages, then a tiny runtime stage:
#   web    - Node builds the React UI into web/dist
#   build  - Go compiles the server (with the UI embedded) and the agent
#            binaries for every platform the gateway offers for download
#   runtime- distroless: no shell, no package manager, runs as non-root
#
# Build:  docker build --build-arg VERSION=v0.1.0 -t patchwright .

# ---- web UI ---------------------------------------------------------------
# --platform=$BUILDPLATFORM: the UI is plain JS/CSS, so build it once on the
# machine running the build even when producing a multi-arch image.
FROM --platform=$BUILDPLATFORM node:22 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---- Go binaries ----------------------------------------------------------
# Go cross-compiles natively, so this stage also runs on the build
# machine's architecture and targets TARGETARCH for the server.
FROM --platform=$BUILDPLATFORM golang:1.24 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
# Dependencies first: this layer is cached until go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The UI built above replaces the placeholder web/dist before go:embed runs.
COPY --from=web /web/dist ./web/dist
ARG VERSION=dev
ARG CHANNEL=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN LDFLAGS="-s -w -X github.com/wilminator/patchwright/internal/version.Version=${VERSION} -X github.com/wilminator/patchwright/internal/version.Channel=${CHANNEL}" && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "$LDFLAGS" -o /out/patchwright ./cmd/patchwright && \
    mkdir -p /out/agents && \
    for p in linux/amd64 linux/arm64 windows/amd64; do \
      os=${p%/*}; arch=${p#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      name=patchwright-agent-$os-$arch$ext; \
      GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o /out/agents/$name ./cmd/patchwright-agent && \
      (cd /out/agents && sha256sum $name | cut -d' ' -f1 > $name.sha256 && echo "${VERSION}" > $name.version) || exit 1; \
    done && \
    # CI signs the agents before the image build (image.yml) and drops the
    # signed copies and their bundles in signed-agents/. Serve exactly those.
    if ls signed-agents/*.sigstore.json >/dev/null 2>&1; then \
      cp signed-agents/* /out/agents/ && \
      for f in /out/agents/patchwright-agent-*; do \
        case "$f" in *.sha256|*.version|*.sigstore.json) continue;; esac; \
        sha256sum "$f" | cut -d' ' -f1 > "$f.sha256"; \
      done; \
    fi && \
    mkdir -p /out/data/artifacts

# ---- runtime --------------------------------------------------------------
# distroless/static has CA certificates and tzdata but no shell: a tool that
# holds server credentials should offer an intruder as little as possible.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/wilminator/patchwright" \
      org.opencontainers.image.description="Patchwright - because someone has to do it wright" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/patchwright /usr/local/bin/patchwright
# Served by the gateway and the API at /agent/v1/download/{os}/{arch}.
COPY --from=build /out/agents/ /opt/patchwright/agents/
# The data directory must be writable by distroless "nonroot" (uid 65532).
COPY --from=build --chown=65532:65532 /out/data/ /var/lib/patchwright/
USER nonroot:nonroot
# Uploaded artifacts live here; mount a volume so they survive upgrades.
VOLUME /var/lib/patchwright
# 8444: web UI + REST API, HTTPS only. 8443: agent gateway (mTLS, agents dial in).
EXPOSE 8444 8443
# No curl in distroless: the binary checks its own /healthz.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/usr/local/bin/patchwright", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/patchwright"]
CMD ["serve", "--roles", "server,worker,gateway"]
