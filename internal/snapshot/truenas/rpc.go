package truenas

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// The TrueNAS API is JSON-RPC 2.0 over a WebSocket at /api/current (or a
// pinned version such as /api/v25.10.0). The REST API (/api/v2.0) was
// deprecated in 25.04 and removed in 26, so it is not used.
//
// Each request is {"jsonrpc":"2.0","id":N,"method":"vm.query","params":[...]}
// and its answer carries the same id with "result" or "error". The server
// may also push notifications (no id), which we skip. Batch calls are not
// allowed, so one request at a time is both required and simplest.
//
// golang.org/x/net/websocket is used because x/net is already in the
// module graph; it is a small, complete RFC 6455 client.

// rpcError is a JSON-RPC error. TrueNAS puts the useful text in
// data.reason (e.g. "[ENOENT] None: Snapshot tank/x@y not found").
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Errname string `json:"errname"`
		Reason  string `json:"reason"`
	} `json:"data"`
}

func (e *rpcError) Error() string {
	if e.Data.Reason != "" {
		return e.Data.Reason
	}
	return fmt.Sprintf("%s (code %d)", e.Message, e.Code)
}

// client is one authenticated API session.
type client struct {
	mu     sync.Mutex
	conn   *websocket.Conn
	nextID int64
}

// dial connects to wss://address/api/<version> and logs in with the API
// key. Only TLS is offered: TrueNAS revokes a user-linked API key that is
// sent over plain HTTP, so a ws:// option would be a foot-gun.
func dial(ctx context.Context, s Settings, apiKey string) (*client, error) {
	url := "wss://" + s.Address + "/api/" + s.APIVersion
	cfg, err := websocket.NewConfig(url, "https://"+s.Address)
	if err != nil {
		return nil, fmt.Errorf("truenas: %w", err)
	}
	// InsecureSkipVerify only when the admin asks (a fresh TrueNAS uses a
	// self-signed certificate). Prefer installing a real certificate or
	// at least a long-lived one you trust.
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: s.Insecure, MinVersion: tls.VersionTLS12} //nolint:gosec // opt-in setting
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := cfg.DialContext(dctx)
	if err != nil {
		return nil, fmt.Errorf("truenas: connect %s: %w", url, err)
	}
	conn.MaxPayloadBytes = 64 << 20 // vm.query on a big box is a few MB at most
	c := &client{conn: conn}
	var r struct {
		ResponseType string `json:"response_type"`
	}
	// auth.login_ex replaces auth.login_with_api_key (deprecated in 26,
	// removed in 27). API_KEY_PLAIN sends the key over the TLS session.
	err = c.call(ctx, "auth.login_ex", []any{map[string]any{
		"mechanism": "API_KEY_PLAIN", "username": s.Username, "api_key": apiKey,
	}}, &r)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("truenas: login: %w", err)
	}
	if r.ResponseType != "SUCCESS" {
		c.Close()
		return nil, fmt.Errorf("truenas: login as %q: %s (check the API key, that it belongs to this user, and that it is not revoked or expired)", s.Username, r.ResponseType)
	}
	return c, nil
}

func (c *client) Close() error { return c.conn.Close() }

// call sends one request and decodes its result into out (nil to discard).
// Cancelling ctx closes the connection, which unblocks the read; the
// client is single-use per provider operation, so that is acceptable.
func (c *client) call(ctx context.Context, method string, params []any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if params == nil {
		params = []any{}
	}
	c.nextID++
	id := c.nextID
	req, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.conn.Close() })
	defer stop()
	if err := websocket.Message.Send(c.conn, string(req)); err != nil {
		return ctxOr(ctx, fmt.Errorf("truenas %s: send: %w", method, err))
	}
	for {
		var msg []byte
		if err := websocket.Message.Receive(c.conn, &msg); err != nil {
			return ctxOr(ctx, fmt.Errorf("truenas %s: receive: %w", method, err))
		}
		var resp struct {
			ID     *int64          `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *rpcError       `json:"error"`
		}
		if err := json.Unmarshal(msg, &resp); err != nil {
			return fmt.Errorf("truenas %s: bad response: %w", method, err)
		}
		if resp.ID == nil || *resp.ID != id {
			continue // a notification (collection_update, ...) or a stale reply
		}
		if resp.Error != nil {
			return fmt.Errorf("truenas %s: %w", method, resp.Error)
		}
		if out == nil || len(resp.Result) == 0 || string(resp.Result) == "null" {
			return nil
		}
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("truenas %s: decode result: %w", method, err)
		}
		return nil
	}
}

func ctxOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// callJob calls a method that may be a middleware "job" (vm.stop is; the
// docs do not say for every method). A job returns its numeric id at once
// and runs in the background, so if the result is a number we poll
// core.get_jobs until the job finishes and report its error, if any.
func (c *client) callJob(ctx context.Context, method string, params []any, poll time.Duration) error {
	var raw json.RawMessage
	if err := c.call(ctx, method, params, &raw); err != nil {
		return err
	}
	var jobID int64
	if len(raw) == 0 || json.Unmarshal(raw, &jobID) != nil {
		return nil // not a job: the call has completed
	}
	return c.waitJob(ctx, method, jobID, poll)
}

func (c *client) waitJob(ctx context.Context, method string, jobID int64, poll time.Duration) error {
	for {
		var jobs []struct {
			State string `json:"state"`
			Error string `json:"error"`
		}
		if err := c.call(ctx, "core.get_jobs", []any{[]any{[]any{"id", "=", jobID}}}, &jobs); err != nil {
			return err
		}
		if len(jobs) == 0 {
			return fmt.Errorf("truenas %s: job %d disappeared", method, jobID)
		}
		switch jobs[0].State {
		case "SUCCESS":
			return nil
		case "FAILED", "ABORTED":
			return fmt.Errorf("truenas %s: job %d %s: %s", method, jobID, strings.ToLower(jobs[0].State), jobs[0].Error)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// errNotFound reports whether an API error means "no such object".
func errNotFound(err error) bool {
	var re *rpcError
	return errors.As(err, &re) && (re.Data.Errname == "ENOENT" || strings.Contains(re.Data.Reason, "ENOENT"))
}
