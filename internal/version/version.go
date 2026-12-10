// Package version holds build metadata, set at link time with -ldflags.
package version

// Version is overridden in release builds:
//
//	go build -ldflags "-X github.com/wilminator/patchwright/internal/version.Version=v0.1.0"
var Version = "dev"
