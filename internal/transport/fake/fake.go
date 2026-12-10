// Package fake is an in-memory transport.Transport for driver and job tests.
// Register canned responses by matching a substring of the script.
package fake

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"

	"github.com/wilminator/patchwright/internal/transport"
)

// Response is what a matched command returns.
type Response struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

type rule struct {
	contains string
	resp     Response
}

// Transport records every command and replies from rules (first match wins).
type Transport struct {
	K        transport.Kind
	mu       sync.Mutex
	rules    []rule
	Commands []transport.Command
	Files    map[string][]byte
}

// New returns a fake of the given kind.
func New(k transport.Kind) *Transport { return &Transport{K: k, Files: map[string][]byte{}} }

// On registers a response for any script containing substr.
func (t *Transport) On(substr string, r Response) *Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rules = append(t.rules, rule{substr, r})
	return t
}

func (t *Transport) Kind() transport.Kind { return t.K }

func (t *Transport) Run(_ context.Context, cmd transport.Command) (transport.Result, error) {
	t.mu.Lock()
	t.Commands = append(t.Commands, cmd)
	rules := append([]rule(nil), t.rules...)
	t.mu.Unlock()
	for _, r := range rules {
		if strings.Contains(cmd.Script, r.contains) {
			if cmd.Stdout != nil {
				_, _ = io.WriteString(cmd.Stdout, r.resp.Stdout)
			}
			if cmd.Stderr != nil {
				_, _ = io.WriteString(cmd.Stderr, r.resp.Stderr)
			}
			return transport.Result{ExitCode: r.resp.ExitCode, Stdout: []byte(r.resp.Stdout), Stderr: []byte(r.resp.Stderr)}, r.resp.Err
		}
	}
	return transport.Result{}, fmt.Errorf("fake: no rule for script %q", firstLine(cmd.Script))
}

func (t *Transport) Put(_ context.Context, dst string, r io.Reader, _ fs.FileMode) error {
	var b bytes.Buffer
	if _, err := io.Copy(&b, r); err != nil {
		return err
	}
	t.mu.Lock()
	t.Files[dst] = b.Bytes()
	t.mu.Unlock()
	return nil
}

func (t *Transport) Close() error { return nil }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
