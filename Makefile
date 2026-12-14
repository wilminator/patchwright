VERSION ?= dev
# CHANNEL is "production" only for builds the release workflow makes on main
# or a release tag; it decides which update signatures an agent trusts.
CHANNEL ?= dev
LDFLAGS := -s -w -X github.com/wilminator/patchwright/internal/version.Version=$(VERSION) -X github.com/wilminator/patchwright/internal/version.Channel=$(CHANNEL)
IMAGE ?= ghcr.io/wilminator/patchwright
# Go must not download a different toolchain behind our back.
export GOTOOLCHAIN := local
export CGO_ENABLED := 0

.PHONY: test test-db vet web build agents image run lab docs-check docs-screenshots forensics pwctl
test: vet
	go test ./...
# Database tests need Postgres, e.g.
#   make test-db PATCHWRIGHT_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:5432/pw_test?sslmode=disable
# -p 1: those tests share one database and must not run in parallel.
test-db: vet
	CGO_ENABLED=1 go test -race -p 1 ./...
vet:
	go vet ./...
# The UI is embedded into the server binary; build it first for a binary
# that serves it (otherwise / explains that the UI is missing).
web:
	cd web && npm ci && npm run build
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/patchwright ./cmd/patchwright
# The error bundle tool for post-mortems (docs/error-bundles.md).
pwctl:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/pwctl ./cmd/pwctl

forensics:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/patchwright-forensics ./cmd/patchwright-forensics
# Agent binaries plus .sha256 and .version files, named as the gateway serves them.
agents:
	@mkdir -p bin/agents
	@for p in linux/amd64 linux/arm64 windows/amd64; do \
	  os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
	  name=patchwright-agent-$$os-$$arch$$ext; \
	  echo "building $$name"; \
	  GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o bin/agents/$$name ./cmd/patchwright-agent || exit 1; \
	  (cd bin/agents && sha256sum $$name | cut -d' ' -f1 > $$name.sha256 && echo $(VERSION) > $$name.version); \
	done
image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .
# Run locally against your own Postgres; needs PATCHWRIGHT_DATABASE_URL and
# PATCHWRIGHT_MASTER_KEY (make one with `go run ./cmd/patchwright gen-key`).
run:
	PATCHWRIGHT_ARTIFACT_DIR=$${PATCHWRIGHT_ARTIFACT_DIR:-./bin/data/artifacts} \
	PATCHWRIGHT_AGENT_DOWNLOAD_DIR=$${PATCHWRIGHT_AGENT_DOWNLOAD_DIR:-./bin/agents} \
	go run ./cmd/patchwright serve
lab:
	docker compose -f deploy/compose.yaml up --build

# Documentation. docs-check needs only Node: every embedded image exists,
# every screenshot can be regenerated, and the directions pages contain no
# history or plans. docs-screenshots rebuilds the lab stack with Docker
# Compose, loads demo data and retakes every screenshot in docs/images
# (scripts/docs-screenshots/README.md). Run it, and commit the images,
# whenever a change alters what the UI looks like.
docs-check:
	node scripts/docs-screenshots/check-docs.mjs
docs-screenshots:
	scripts/docs-screenshots/run.sh
