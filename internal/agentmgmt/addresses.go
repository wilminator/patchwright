package agentmgmt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/store"
)

// Where the effective gateway address list came from.
const (
	SourceStored = "stored" // saved by an admin (API / Agents page)
	SourceConfig = "config" // PATCHWRIGHT_GATEWAY_PUBLIC_ADDR / PUBLIC_URL
)

// EffectiveServers returns the gateway addresses new agents get and
// connected agents are synced to: the list an admin stored, if any, else
// the configured one. The stored list wins so that a change made in the
// UI survives a restart with the old environment variable still set.
func (m *Manager) EffectiveServers(ctx context.Context) ([]string, string, error) {
	list, err := m.cfg.Store.GatewayServers(ctx)
	switch {
	case err == nil && len(list) > 0:
		return list, SourceStored, nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return nil, "", err
	}
	return slices.Clone(m.cfg.GatewayAddrs), SourceConfig, nil
}

// CheckReachable refuses gateway address lists that a remote agent could
// not use: an empty list, or one with a loopback address (localhost,
// 127.x, ::1). An agent told to dial 127.0.0.1 dials ITSELF, finds
// nothing listening, and retries forever, which looks like a mysterious
// "agent never connects". allowLocalhost turns the loopback check off,
// for the one case where it is right: an agent on the Patchwright machine
// itself (a lab on a laptop, a demo).
func CheckReachable(servers []string, allowLocalhost bool) error {
	if len(servers) == 0 {
		return api.BadRequest("no gateway address is configured: set PATCHWRIGHT_GATEWAY_PUBLIC_ADDR (host:port agents can reach) or PATCHWRIGHT_PUBLIC_URL, or set the addresses on the Agents page")
	}
	if err := agentproto.ValidateServers(servers); err != nil {
		return api.BadRequest("%v", err)
	}
	if allowLocalhost {
		return nil
	}
	var bad []string
	for _, s := range servers {
		if gateway.IsLoopbackAddr(s) {
			bad = append(bad, s)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return api.BadRequest("gateway address %s is a loopback address: an agent on another machine would try to connect to itself. "+
		"Set PATCHWRIGHT_GATEWAY_PUBLIC_ADDR (or PATCHWRIGHT_PUBLIC_URL) to a host:port the agents can reach, or change the addresses on the Agents page. "+
		"To install an agent on the Patchwright machine itself, set allow_localhost", strings.Join(bad, ", "))
}

// PushResult reports a fleet-wide address change.
type PushResult struct {
	Servers []string `json:"servers"`
	// Pushed agents accepted the new list (they use it from their next
	// reconnect). Failed agents were connected but refused or did not
	// answer (see Failures; most often an agent version without
	// set_servers). Offline agents get the list when they next connect.
	// Skipped agents have their own override and were left alone.
	Pushed   int           `json:"pushed"`
	Failed   int           `json:"failed"`
	Offline  int           `json:"offline"`
	Skipped  int           `json:"skipped"`
	Failures []PushFailure `json:"failures"`
	Note     string        `json:"note,omitempty"`
}

// PushFailure is one agent that did not take the new list.
type PushFailure struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	Error    string `json:"error"`
}

// pushParallel bounds concurrent set_servers requests in a fleet push.
const pushParallel = 16

// SetGatewayServers stores the fleet-wide address list and, with push,
// sends it to every connected agent that has no override of its own.
func (m *Manager) SetGatewayServers(ctx context.Context, servers []string, push, allowLocalhost bool, actor string) (PushResult, error) {
	res := PushResult{Servers: servers, Failures: []PushFailure{}}
	if err := CheckReachable(servers, allowLocalhost); err != nil {
		return res, err
	}
	old, _, err := m.EffectiveServers(ctx)
	if err != nil {
		return res, err
	}
	if err := m.cfg.Store.SetGatewayServers(ctx, servers, actor); err != nil {
		return res, err
	}
	if m.cfg.Gateway != nil {
		m.cfg.Gateway.InvalidateServers()
	}
	agents, err := m.cfg.Store.List(ctx, Filter{})
	if err != nil {
		return res, err
	}
	live := m.live()
	var targets []Agent
	for _, a := range agents {
		if a.Status != StatusActive {
			continue
		}
		switch _, connected := live[a.ID]; {
		case len(a.GatewayServers) > 0:
			res.Skipped++
		case !push || !connected:
			res.Offline++
		default:
			targets = append(targets, a)
		}
	}
	if m.cfg.Gateway == nil {
		res.Note = "this process does not run the gateway role: connected agents receive the new list within about 5 minutes (the gateway re-checks), offline agents when they reconnect"
	} else if !push {
		res.Note = "not pushed: agents receive the new list when they next connect, or within about 5 minutes if connected"
	}

	var mu sync.Mutex
	sem := make(chan struct{}, pushParallel)
	var wg sync.WaitGroup
	for _, a := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(a Agent) {
			defer wg.Done()
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			err := m.cfg.Gateway.SetServers(pctx, a.ID, servers)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				res.Pushed++
			case errors.Is(err, gateway.ErrNotConnected):
				res.Offline++ // disconnected between the listing and the push
			default:
				res.Failed++
				res.Failures = append(res.Failures, PushFailure{AgentID: a.ID, Hostname: a.Hostname, Error: err.Error()})
			}
		}(a)
	}
	wg.Wait()
	m.audit(ctx, actor, "agent.gateway_addresses.update", "gateway", map[string]any{
		"old": old, "new": servers, "push": push, "allow_localhost": allowLocalhost,
		"pushed": res.Pushed, "failed": res.Failed, "offline": res.Offline, "skipped": res.Skipped,
	})
	return res, nil
}

// AgentPushResult reports a per-agent address change.
type AgentPushResult struct {
	AgentID string   `json:"agent_id"`
	Servers []string `json:"servers"` // the list the agent should now have
	// Override is true when the agent has its own list, false when it
	// follows the fleet-wide list again.
	Override  bool   `json:"override"`
	Connected bool   `json:"connected"`
	Pushed    bool   `json:"pushed"`
	Error     string `json:"error,omitempty"`
}

// SetAgentServers gives one agent its own address list (nil or empty:
// back to the fleet-wide list) and pushes the result if it is connected.
// The override is stored, so the gateway's sync after each connect keeps
// the agent on it instead of "correcting" it back to the fleet list.
func (m *Manager) SetAgentServers(ctx context.Context, a Agent, servers []string, allowLocalhost bool, actor string) (AgentPushResult, error) {
	res := AgentPushResult{AgentID: a.ID, Override: len(servers) > 0}
	if len(servers) == 0 {
		servers = nil
	} else if err := CheckReachable(servers, allowLocalhost); err != nil {
		return res, err
	}
	if _, err := m.cfg.Store.SetAgentServers(ctx, a.ID, servers); err != nil {
		return res, err
	}
	effective := servers
	if effective == nil {
		var err error
		if effective, _, err = m.EffectiveServers(ctx); err != nil {
			return res, err
		}
	}
	res.Servers = effective
	if _, ok := m.live()[a.ID]; ok && len(effective) > 0 {
		res.Connected = true
		if err := m.cfg.Gateway.SetServers(ctx, a.ID, effective); err != nil {
			res.Error = err.Error()
		} else {
			res.Pushed = true
		}
	}
	m.audit(ctx, actor, "agent.gateway_addresses.set", "agent:"+a.ID, map[string]any{
		"old_override": a.GatewayServers, "override": servers, "effective": effective,
		"pushed": res.Pushed, "error": res.Error,
	})
	return res, nil
}

// installServers is the address list for install commands, checked.
func (m *Manager) installServers(ctx context.Context, allowLocalhost bool) ([]string, error) {
	list, _, err := m.EffectiveServers(ctx)
	if err != nil {
		return nil, fmt.Errorf("read gateway addresses: %w", err)
	}
	if err := CheckReachable(list, allowLocalhost); err != nil {
		return nil, err
	}
	return list, nil
}
