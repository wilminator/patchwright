# Build stage: compile a static binary (no libc needed at runtime).
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/wilminator/patchwright/internal/version.Version=${VERSION}" \
    -o /out/patchwright ./cmd/patchwright

# Runtime stage: distroless has no shell or package manager, which keeps
# the attack surface of a tool that holds server credentials small.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/patchwright /patchwright
EXPOSE 8080
ENTRYPOINT ["/patchwright"]
CMD ["-roles", "server,worker,gateway"]
