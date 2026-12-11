package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport/ssh"
)

// PinHostKey returns the trust-on-first-use callback for srv: it pins the
// first SSH host key seen together with the IP that presented it, and
// writes a "server.host_key_pin" audit entry (actor "system") so the
// user activity report shows when and from where each key was trusted.
func PinHostKey(ctx context.Context, st store.Store, srv model.Server, logf func(string, ...any)) func(fp, ip string) error {
	return func(fp, ip string) error {
		ctx := context.WithoutCancel(ctx)
		if logf != nil {
			logf("pinning new host key %s from %s (trust on first use)", fp, ip)
		}
		if err := st.SetHostKeyFingerprint(ctx, srv.ID, fp, ip); err != nil {
			return err
		}
		auditSystem(ctx, st, "server.host_key_pin", srv.ID, map[string]any{
			"fingerprint": fp, "ip": ip, "address": srv.Address, "reason": "trust on first use",
		})
		return nil
	}
}

// NoteHostKeyMismatch records a host key mismatch found in a dial error
// on the server record (so the UI can offer to accept that exact key) and,
// the first time a given key/IP pair is seen, in the audit log. Any other
// error is ignored. The job still fails: nothing here trusts the key.
func NoteHostKeyMismatch(ctx context.Context, st store.Store, srv model.Server, dialErr error, logf func(string, ...any)) {
	var mm *ssh.HostKeyMismatchError
	if !errors.As(dialErr, &mm) {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if logf != nil {
		logf("SSH host key changed: pinned %s (from %s), server at %s now presents %s. "+
			"Verify it on the host and accept it on the server page (docs/maintenance/ssh-host-keys.md)",
			mm.Pinned, orUnknown(srv.HostKeyIP), mm.RemoteIP, mm.Presented)
	}
	isNew, err := st.RecordHostKeyMismatch(ctx, srv.ID, mm.Presented, mm.RemoteIP)
	if err != nil {
		if logf != nil {
			logf("could not record host key mismatch: %v", err)
		}
		return
	}
	if isNew {
		auditSystem(ctx, st, "server.host_key_mismatch", srv.ID, map[string]any{
			"address":      srv.Address,
			"pinned":       mm.Pinned,
			"pinned_ip":    srv.HostKeyIP,
			"presented":    mm.Presented,
			"presented_ip": mm.RemoteIP,
			"ip_changed":   srv.HostKeyIP != "" && srv.HostKeyIP != mm.RemoteIP,
		})
	}
}

func auditSystem(ctx context.Context, st store.Store, action string, serverID int64, details any) {
	raw, _ := json.Marshal(details)
	_ = st.Audit(ctx, model.AuditEntry{
		Actor: "system", Action: action, Target: fmt.Sprintf("server:%d", serverID), Details: raw,
	})
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown IP"
	}
	return s
}
