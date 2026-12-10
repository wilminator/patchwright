package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/store"
)

// MaxBodyBytes caps request bodies. Nothing in this API legitimately sends
// more than a few KB (an SSH private key is the largest thing), so 1 MiB
// is generous while stopping a client from making us buffer gigabytes.
const MaxBodyBytes = 1 << 20

// Error is an error that already knows its HTTP status and the error code
// from docs/api.md. Handlers return these for problems the client caused;
// anything else is reported as a 500 by WriteErr.
type Error struct {
	Status int
	Code   string
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

// BadRequest makes a 400 bad_request error (validation failures).
func BadRequest(format string, args ...any) error {
	return &Error{http.StatusBadRequest, "bad_request", fmt.Sprintf(format, args...)}
}

// Forbidden makes a 403 forbidden error.
func Forbidden(msg string) error { return &Error{http.StatusForbidden, "forbidden", msg} }

// NotFound makes a 404 not_found error.
func NotFound(msg string) error { return &Error{http.StatusNotFound, "not_found", msg} }

// WriteErr turns any error into the standard error response:
// *Error -> its status; store.ErrNotFound -> 404; store.ErrConflict -> 409;
// anything else -> 500 with a generic message (details go to the log, not
// to the client, since they may contain SQL or hostnames).
func WriteErr(w http.ResponseWriter, err error) {
	var e *Error
	switch {
	case errors.As(err, &e):
		auth.WriteError(w, e.Status, e.Code, e.Msg)
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		slog.Error("api: internal error", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// WriteJSON writes v as JSON with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("api: write response", "err", err)
	}
}

// Items wraps a list in the {"items": [...]} envelope. A nil slice becomes
// [] so clients never have to handle "items": null.
func Items[T any](items []T) map[string]any {
	if items == nil {
		items = []T{}
	}
	return map[string]any{"items": items}
}

// DecodeJSON reads one JSON object from the request body into dst.
//
// It is strict on purpose: unknown fields are rejected (a typo like
// "securty_only" should fail loudly, not silently install everything), the
// body is size-limited, and trailing data after the object is an error.
// An empty body returns a 400 too; see decodeOptional for endpoints where
// the body may be omitted.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	err := decode(w, r, dst)
	if errors.Is(err, io.EOF) {
		return BadRequest("request body is required")
	}
	return err
}

// decodeOptional is DecodeJSON that accepts an empty body, leaving dst as is.
func decodeOptional(w http.ResponseWriter, r *http.Request, dst any) error {
	err := decode(w, r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func decode(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return &Error{http.StatusRequestEntityTooLarge, "bad_request", "request body too large"}
		}
		return BadRequest("invalid JSON body: %v", err)
	}
	if dec.More() {
		return BadRequest("invalid JSON body: unexpected data after object")
	}
	return nil
}

// PathID parses a positive integer path parameter such as {id}.
func PathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, BadRequest("invalid %s %q", name, r.PathValue(name))
	}
	return id, nil
}

// queryBool parses an optional boolean query parameter.
func queryBool(r *http.Request, name string) (*bool, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return nil, BadRequest("invalid %s %q", name, v)
	}
	return &b, nil
}

// queryInt parses an optional integer query parameter with bounds.
func queryInt(r *http.Request, name string, def, lo, hi int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, BadRequest("%s must be an integer from %d to %d", name, lo, hi)
	}
	return n, nil
}

// queryID parses an optional positive id query parameter.
func queryID(r *http.Request, name string) (*int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		return nil, BadRequest("invalid %s %q", name, v)
	}
	return &id, nil
}

// optionalID is a JSON field that distinguishes "absent" from "null", which
// PATCH needs: {"credential_id": null} clears it, omitting it keeps it.
type optionalID struct {
	Set   bool
	Value *int64
}

func (o *optionalID) UnmarshalJSON(b []byte) error {
	o.Set = true
	if strings.TrimSpace(string(b)) == "null" {
		o.Value = nil
		return nil
	}
	var v int64
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

// MarshalJSON writes the value (or null), so audit details read naturally.
func (o optionalID) MarshalJSON() ([]byte, error) { return json.Marshal(o.Value) }
