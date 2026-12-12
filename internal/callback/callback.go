// Package callback implements the opt-in "server is back" signal for reboot
// jobs. Before a reboot, Patchwright puts a run-once script on the server (a
// scheduled task on Windows, a one-shot systemd service on Linux). After the
// reboot the script waits until the server looks idle, reports its boot time
// and whether it still needs a reboot to Patchwright with a one-time token,
// then removes itself. It needs no agent, so it also works on Windows
// Server 2012 R2. If no report arrives the reboot job keeps polling, so a
// blocked callback never fails a reboot.
package callback

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Migrations holds this package's goose SQL migrations (00800+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_callback_version"

// ReportPath is where the script reports; the token is the last segment.
const ReportPath = "/api/v1/callbacks/reboot/"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Pin describes the Patchwright server certificate the script must see.
// Zero means "trust the operating system's store" (a publicly trusted
// certificate, for example behind a reverse proxy).
type Pin struct {
	SPKISHA256 string // base64 of SHA-256 over the public key, for curl --pinnedpubkey
	CertSHA256 string // upper-case hex SHA-256 of the certificate, for PowerShell
}

// PinFromFile reads the first certificate of a PEM file.
func PinFromFile(path string) (Pin, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Pin{}, err
	}
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			return Pin{}, errors.New("no certificate found in " + path)
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return Pin{}, err
		}
		spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		whole := sha256.Sum256(c.Raw)
		return Pin{SPKISHA256: base64.StdEncoding.EncodeToString(spki[:]), CertSHA256: strings.ToUpper(hex.EncodeToString(whole[:]))}, nil
	}
}

// Report is what the server sent back.
type Report struct {
	BootTime     time.Time
	RebootNeeded *bool
}

// Service creates callbacks and receives their reports.
type Service struct {
	DB DB
	// PublicURL is the https base URL the server can reach Patchwright on
	// (PATCHWRIGHT_PUBLIC_URL). Callbacks are unavailable without https.
	PublicURL string
	Pin       Pin
	// TTL is how long a token lives. Default 2 hours.
	TTL time.Duration
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Setting keys and per-server modes.
const (
	SettingKey  = "reboot_callback" // app_settings document {"enabled":bool}
	ModeDefault = "default"         // follow the global setting
	ModeOn      = "on"
	ModeOff     = "off"
)

// ServerMode returns the per-server choice: default, on or off.
func (s *Service) ServerMode(ctx context.Context, serverID int64) (string, error) {
	var m string
	err := s.DB.QueryRow(ctx, `SELECT mode FROM reboot_callback_servers WHERE server_id=$1`, serverID).Scan(&m)
	if errors.Is(err, pgx.ErrNoRows) {
		return ModeDefault, nil
	}
	return m, err
}

// SetServerMode saves the per-server choice; "default" clears it.
func (s *Service) SetServerMode(ctx context.Context, serverID int64, mode string) error {
	switch mode {
	case ModeDefault:
		_, err := s.DB.Exec(ctx, `DELETE FROM reboot_callback_servers WHERE server_id=$1`, serverID)
		return err
	case ModeOn, ModeOff:
		_, err := s.DB.Exec(ctx, `INSERT INTO reboot_callback_servers (server_id, mode) VALUES ($1,$2)
			ON CONFLICT (server_id) DO UPDATE SET mode=EXCLUDED.mode`, serverID, mode)
		return err
	}
	return fmt.Errorf("mode must be default, on or off")
}

// GlobalEnabled reads the global opt-in (off until an admin turns it on).
func (s *Service) GlobalEnabled(ctx context.Context) bool {
	var raw []byte
	if s.DB.QueryRow(ctx, `SELECT value FROM app_settings WHERE key=$1`, SettingKey).Scan(&raw) != nil {
		return false
	}
	var v struct {
		Enabled bool `json:"enabled"`
	}
	return json.Unmarshal(raw, &v) == nil && v.Enabled
}

func (s *Service) urlOK() bool { return strings.HasPrefix(s.PublicURL, "https://") }

// IsEnabled is true when the server's mode (or the global setting) turns the
// callback on and Patchwright has an https URL for the script to report to.
func (s *Service) IsEnabled(ctx context.Context, serverID int64) bool {
	if !s.urlOK() {
		return false
	}
	switch m, _ := s.ServerMode(ctx, serverID); m {
	case ModeOn:
		return true
	case ModeOff:
		return false
	}
	return s.GlobalEnabled(ctx)
}

func hashToken(tok string) []byte { h := sha256.Sum256([]byte(tok)); return h[:] }

// Handle identifies one prepared callback inside a job.
type Handle struct {
	hash []byte
	// Install and Check/Remove are scripts to run on the server as root or
	// Administrator. Install returns exit 3 when the server cannot take the
	// callback (no systemd); Check prints "present" or "absent"; Remove
	// deletes whatever is left.
	Install, Check, Remove string
}

// Prepare creates a token for serverID's reboot in job jobID and renders the
// scripts for family ("windows" or anything else for Linux).
func (s *Service) Prepare(ctx context.Context, serverID, jobID int64, family string) (*Handle, error) {
	if !s.IsEnabled(ctx, serverID) {
		return nil, errors.New("reboot callbacks are off")
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	h := hashToken(tok)
	if _, err := s.DB.Exec(ctx, `INSERT INTO reboot_callbacks (token_hash, server_id, job_id, expires_at)
		VALUES ($1,$2,$3,$4)`, h, serverID, jobID, s.now().Add(ttl)); err != nil {
		return nil, err
	}
	// Tidy up old rows now and then.
	_, _ = s.DB.Exec(ctx, `DELETE FROM reboot_callbacks WHERE expires_at < $1`, s.now().Add(-24*time.Hour))
	p := scriptParams{URL: strings.TrimRight(s.PublicURL, "/") + ReportPath + tok, ID: hex.EncodeToString(h[:6]), Pin: s.Pin}
	hd := &Handle{hash: h}
	if family == "windows" {
		hd.Install, hd.Check, hd.Remove = windowsInstall(p), windowsCheck(p), windowsRemove(p)
	} else {
		hd.Install, hd.Check, hd.Remove = linuxInstall(p), linuxCheck(p), linuxRemove(p)
	}
	return hd, nil
}

// Poll returns the report, if the server has sent one.
func (s *Service) Poll(ctx context.Context, h *Handle) (Report, bool, error) {
	var at, boot *time.Time
	var needed *bool
	err := s.DB.QueryRow(ctx, `SELECT reported_at, boot_time, reboot_needed FROM reboot_callbacks WHERE token_hash=$1`, h.hash).Scan(&at, &boot, &needed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Report{}, false, nil
	}
	if err != nil || at == nil || boot == nil {
		return Report{}, false, err
	}
	return Report{BootTime: *boot, RebootNeeded: needed}, true, nil
}

// Forget invalidates the token (the reboot job is over).
func (s *Service) Forget(ctx context.Context, h *Handle) {
	_, _ = s.DB.Exec(ctx, `DELETE FROM reboot_callbacks WHERE token_hash=$1`, h.hash)
}

// ErrRefused is returned for an unknown, used or expired token.
var ErrRefused = errors.New("callback token is not valid")

type reportBody struct {
	BootTime     time.Time `json:"boot_time"`
	RebootNeeded *bool     `json:"reboot_needed"`
}

// Accept records a report. The token works once.
func (s *Service) Accept(ctx context.Context, token string, body reportBody) error {
	if body.BootTime.IsZero() || body.BootTime.After(s.now().Add(5*time.Minute)) {
		return fmt.Errorf("boot_time is missing or in the future")
	}
	tag, err := s.DB.Exec(ctx, `UPDATE reboot_callbacks SET reported_at=$2, boot_time=$3, reboot_needed=$4
		WHERE token_hash=$1 AND reported_at IS NULL AND expires_at > $2`, hashToken(token), s.now(), body.BootTime.UTC(), body.RebootNeeded)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRefused
	}
	return nil
}

// Routes registers the report endpoint. It needs no login: the one-time
// token in the URL is the credential, and it can only record this one report.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+ReportPath+"{token}", func(w http.ResponseWriter, r *http.Request) {
		var body reportBody
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		switch err := s.Accept(r.Context(), r.PathValue("token"), body); {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrRefused):
			http.Error(w, "refused", http.StatusForbidden)
		default:
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
}
