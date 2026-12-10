package agentmgmt

import (
	"bytes"
	"io"
	"strings"
	"sync"
)

// redactWriter replaces every occurrence of the secrets with "[REDACTED]"
// before passing output on to the job log.
//
// It buffers up to the end of each line, because a write boundary can fall
// in the middle of a secret: "pwe_abc" + "def..." in two writes would slip
// past a per-write replace. Close flushes the last partial line.
type redactWriter struct {
	mu      sync.Mutex
	w       io.Writer
	secrets []string
	buf     bytes.Buffer
}

func newRedactWriter(w io.Writer, secrets ...string) *redactWriter {
	var s []string
	for _, x := range secrets {
		if x != "" {
			s = append(s, x)
		}
	}
	return &redactWriter{w: w, secrets: s}
}

func (r *redactWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.Write(p)
	if i := bytes.LastIndexByte(r.buf.Bytes(), '\n'); i >= 0 {
		line := r.buf.Next(i + 1)
		if _, err := io.WriteString(r.w, redact(string(line), r.secrets)); err != nil {
			return len(p), err
		}
	}
	// A runaway line with no newline: flush it rather than grow forever.
	// Redact first, then hold back a tail one byte shorter than the longest
	// secret: that tail may be the start of a secret that completes in the
	// next write, and anything longer would already have been redacted.
	if r.buf.Len() > 64<<10 {
		keep := 0
		for _, s := range r.secrets {
			keep = max(keep, len(s)-1)
		}
		red := redact(r.buf.String(), r.secrets)
		r.buf.Reset()
		cut := max(len(red)-keep, 0)
		r.buf.WriteString(red[cut:])
		if _, err := io.WriteString(r.w, red[:cut]); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

// Close writes any buffered partial line.
func (r *redactWriter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buf.Len() == 0 {
		return nil
	}
	_, err := io.WriteString(r.w, redact(r.buf.String(), r.secrets))
	r.buf.Reset()
	return err
}

func redact(s string, secrets []string) string {
	for _, x := range secrets {
		s = strings.ReplaceAll(s, x, "[REDACTED]")
	}
	return s
}
