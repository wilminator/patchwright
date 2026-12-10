VERSION ?= dev
LDFLAGS := -s -w -X github.com/wilminator/patchwright/internal/version.Version=$(VERSION)

.PHONY: test build agents run lab
test:
	go vet ./... && go test ./...
build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/patchwright ./cmd/patchwright
agents:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/patchwright-agent-linux-amd64 ./cmd/patchwright-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/patchwright-agent-linux-arm64 ./cmd/patchwright-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/patchwright-agent-windows-amd64.exe ./cmd/patchwright-agent
run:
	go run ./cmd/patchwright
lab:
	docker compose -f deploy/compose.yaml up --build
