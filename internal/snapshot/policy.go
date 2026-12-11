package snapshot

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/wilminator/patchwright/internal/store"
)

// Mode says how a server is snapshotted before patching.
type Mode string

const (
	// ModeAuto is the default: the server's hypervisor/cloud target if it
	// has one, else the OS-level provider if one exists.
	ModeAuto Mode = "auto"
	// ModeNone turns pre-install snapshots off for the server.
	ModeNone Mode = "none"
	// ModeHypervisor uses a hypervisor/cloud provider only, never the OS
	// level one.
	ModeHypervisor Mode = "hypervisor"
	// ModeOS uses the OS-level provider only, optionally forcing one method.
	ModeOS Mode = "os"
)

type forceKey struct{}

// WithForce marks ctx so servers whose policy is "none" are snapshotted
// anyway (as "auto"). A deployment plan's "snapshot all" override uses it;
// a server's explicit hypervisor/os policy is still honoured.
func WithForce(ctx context.Context) context.Context { return context.WithValue(ctx, forceKey{}, true) }

func forced(ctx context.Context) bool { v, _ := ctx.Value(forceKey{}).(bool); return v }

// ErrDisabled means the effective policy is "none": nobody asked for this
// server to be snapshotted, so callers skip it instead of failing it.
var ErrDisabled = errors.New("snapshots are turned off for this server")

// OSMethods are the OS-level method names a policy may force. They mirror
// the ossnap.Method constants (ossnap imports this package, not the other
// way round).
var OSMethods = []string{"snapper", "lvm", "zfs", "dnf_history", "package_versions", "restore_point", "kb_uninstall"}

// Policy is one snapshot policy, stored per server and per group.
type Policy struct {
	Mode Mode `json:"mode"`
	// ProviderID picks the hypervisor/cloud provider (ModeHypervisor).
	// Zero with ModeHypervisor means "the server's own snapshot target".
	ProviderID int64 `json:"provider_id,omitempty"`
	// Method forces an OS-level method (ModeOS); empty = best available.
	Method string `json:"method,omitempty"`
}

// ServerPolicy is a server's own override.
type ServerPolicy struct {
	ServerID  int64     `json:"server_id"`
	UpdatedAt time.Time `json:"updated_at"`
	Policy
}

// GroupPolicy is the default for the servers of one group.
type GroupPolicy struct {
	GroupID   int64     `json:"group_id"`
	UpdatedAt time.Time `json:"updated_at"`
	Policy
}

// Source names where an effective policy came from.
type Source string

const (
	SourceServer  Source = "server"
	SourceGroup   Source = "group"
	SourceDefault Source = "default"
)

// Effective is the policy that applies to a server and where it comes from.
type Effective struct {
	Policy
	Source  Source `json:"source"`
	GroupID int64  `json:"group_id,omitempty"` // when Source is "group"
}

// Validate checks a policy against the configured providers.
func (s *Service) validatePolicy(ctx context.Context, p Policy) error {
	switch p.Mode {
	case ModeAuto, ModeNone:
		if p.ProviderID != 0 || p.Method != "" {
			return badRequest{fmt.Errorf("mode %q takes no provider_id or method", p.Mode)}
		}
	case ModeHypervisor:
		if p.Method != "" {
			return badRequest{errors.New("method only applies to mode \"os\"")}
		}
		if p.ProviderID != 0 {
			cfg, err := s.Store.GetProvider(ctx, p.ProviderID)
			if errors.Is(err, store.ErrNotFound) {
				return badRequest{errors.New("provider_id does not exist")}
			}
			if err != nil {
				return err
			}
			if cfg.Kind == KindOS {
				return badRequest{errors.New("the OS-level provider is not a hypervisor/cloud provider; use mode \"os\"")}
			}
		}
	case ModeOS:
		if p.ProviderID != 0 {
			return badRequest{errors.New("mode \"os\" takes no provider_id")}
		}
		if p.Method != "" {
			ok := false
			for _, m := range OSMethods {
				ok = ok || m == p.Method
			}
			if !ok {
				return badRequest{fmt.Errorf("unknown method %q (one of %v)", p.Method, OSMethods)}
			}
		}
	default:
		return badRequest{fmt.Errorf("unknown mode %q (auto, none, hypervisor or os)", p.Mode)}
	}
	return nil
}

// EffectivePolicy resolves the policy for a server: its own override, else
// its groups' defaults, else auto. With several groups, a group whose
// default snapshots beats one that says "none" (a server in a protected
// group stays protected), then the lowest group id wins, so the answer is
// stable.
func (s *Service) EffectivePolicy(ctx context.Context, serverID int64) (Effective, error) {
	sp, err := s.Store.GetServerPolicy(ctx, serverID)
	if err == nil {
		return Effective{Policy: sp.Policy, Source: SourceServer}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return Effective{}, err
	}
	srv, err := s.Servers.GetServer(ctx, serverID)
	if err != nil {
		return Effective{}, err
	}
	gps, err := s.Store.ListGroupPolicies(ctx, srv.GroupIDs)
	if err != nil {
		return Effective{}, err
	}
	sort.Slice(gps, func(i, j int) bool {
		if (gps[i].Mode == ModeNone) != (gps[j].Mode == ModeNone) {
			return gps[j].Mode == ModeNone
		}
		return gps[i].GroupID < gps[j].GroupID
	})
	if len(gps) > 0 {
		return Effective{Policy: gps[0].Policy, Source: SourceGroup, GroupID: gps[0].GroupID}, nil
	}
	return Effective{Policy: Policy{Mode: ModeAuto}, Source: SourceDefault}, nil
}
