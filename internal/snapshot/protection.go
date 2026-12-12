package snapshot

import (
	"context"
	"errors"
)

// Level says how much a deployment's snapshot would be able to undo.
type Level string

const (
	// LevelFull: the whole disk is restored (hypervisor/cloud snapshot, or an
	// OS-level snapper/LVM/ZFS snapshot or Windows restore point).
	LevelFull Level = "full"
	// LevelPackage: only package versions can be put back, and only while the
	// repositories still offer them. Not a real snapshot.
	LevelPackage Level = "package"
	// LevelNone: nothing can snapshot this server.
	LevelNone Level = "none"
	// LevelDisabled: the server's snapshot policy is "none", an explicit
	// opt-out.
	LevelDisabled Level = "disabled"
)

// Protection is what a deployment's snapshot step would give a server.
type Protection struct {
	Level Level `json:"level"`
	// Provider is the provider kind that would snapshot it ("vmware", "os", ...).
	Provider string `json:"provider,omitempty"`
	// Method is the OS-level method that would be used, if any.
	Method string `json:"method,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Real reports whether the snapshot restores the whole system.
func (p Protection) Real() bool { return p.Level == LevelFull }

// Protector is implemented by providers that cannot assume every snapshot
// is a full one (the OS-level provider). Providers that do not implement it
// always give a full snapshot.
type Protector interface {
	Protection(ctx context.Context, t Target) (Protection, error)
}

// Protection says what taking a snapshot of the server would give it now,
// without taking one. It follows the same path as TakeSnapshot, so the answer
// matches what a deployment will do.
func (s *Service) Protection(ctx context.Context, serverID int64) (Protection, error) {
	t, st, err := s.TargetFor(ctx, serverID)
	switch {
	case errors.Is(err, ErrDisabled):
		return Protection{Level: LevelDisabled, Detail: ErrDisabled.Error()}, nil
	case errors.Is(err, ErrNoTarget):
		return Protection{Level: LevelNone, Detail: "no hypervisor/cloud target and no OS-level snapshot provider"}, nil
	case err != nil:
		return Protection{}, err
	}
	p, cfg, err := s.Provider(ctx, st.ProviderID)
	if err != nil {
		return Protection{}, err
	}
	if pr, ok := p.(Protector); ok {
		out, err := pr.Protection(ctx, t)
		if err != nil {
			return Protection{}, err
		}
		out.Provider = cfg.Kind
		return out, nil
	}
	return Protection{Level: LevelFull, Provider: cfg.Kind}, nil
}
