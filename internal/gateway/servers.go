package gateway

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
)

// serversCacheTTL bounds how stale the gateway's copy of the fleet-wide
// address list may be. Every connect and every SeenEvery tick consults
// it, so without a cache a large fleet would query the database for the
// same single row thousands of times a minute.
const serversCacheTTL = 30 * time.Second

// SetServers sends a new list of gateway addresses to a connected agent
// (op set_servers). It returns once the agent has validated and saved the
// list; the agent keeps its current tunnel and uses the list from its next
// reconnect. ErrNotConnected means the agent is offline: it will get the
// list after it reconnects (see syncServers).
func (g *Gateway) SetServers(ctx context.Context, agentID string, servers []string) error {
	if err := agentproto.ValidateServers(servers); err != nil {
		return err
	}
	st, stop, err := g.openStream(ctx, agentID)
	if err != nil {
		return err
	}
	defer stop()
	if err := agentproto.WriteJSON(st, agentproto.Header{Op: agentproto.OpSetServers, Servers: servers}); err != nil {
		return ctxErr(ctx, err)
	}
	if _, err := readAck(st); err != nil {
		return ctxErr(ctx, fmt.Errorf("gateway: set_servers on %s: %w", agentID, err))
	}
	g.mu.Lock()
	if s := g.sessions[agentID]; s != nil {
		s.info.Servers = slices.Clone(servers)
	}
	g.mu.Unlock()
	g.log.Info("agent gateway addresses updated", "agent", agentID, "servers", servers)
	return nil
}

// InvalidateServers drops the cached fleet-wide list, so a change made in
// this process is pushed on the next connect without waiting for the TTL.
func (g *Gateway) InvalidateServers() {
	g.serversMu.Lock()
	g.serversFetched = time.Time{}
	g.serversMu.Unlock()
}

// defaultServers returns the (cached) fleet-wide list.
func (g *Gateway) defaultServers(ctx context.Context) ([]string, error) {
	if g.cfg.DefaultServers == nil {
		return nil, nil
	}
	g.serversMu.Lock()
	defer g.serversMu.Unlock()
	if !g.serversFetched.IsZero() && time.Since(g.serversFetched) < serversCacheTTL {
		return g.serversCache, nil
	}
	list, err := g.cfg.DefaultServers(ctx)
	if err != nil {
		return nil, err
	}
	g.serversCache, g.serversFetched = list, time.Now()
	return list, nil
}

// syncServers pushes the address list the agent should have, if it has a
// different one. The wanted list is the agent's own override (set with
// POST /agents/{id}/set-servers) or else the fleet-wide list. Agents that
// did not report a list in their Hello predate set_servers and are left
// alone. Errors are only logged: the next tick or reconnect retries.
func (g *Gateway) syncServers(ctx context.Context, agentID string, rec AgentRecord) {
	g.mu.Lock()
	s := g.sessions[agentID]
	var have []string
	if s != nil {
		have = slices.Clone(s.info.Servers)
	}
	g.mu.Unlock()
	if s == nil || have == nil {
		return
	}
	want := rec.Servers
	if len(want) == 0 {
		var err error
		if want, err = g.defaultServers(ctx); err != nil {
			g.log.Warn("read gateway addresses", "err", err)
			return
		}
	}
	if len(want) == 0 || slices.Equal(want, have) {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := g.SetServers(pctx, agentID, want); err != nil {
		g.log.Warn("could not update the agent's gateway addresses", "agent", agentID, "err", err)
	}
}

// IsLoopbackAddr reports whether a gateway address ("host:port" or a bare
// host) points at the machine it is used on: "localhost" (and
// *.localhost), any 127.0.0.0/8 or ::1 address, or the "unspecified"
// addresses 0.0.0.0 / :: (which also connect locally).
//
// It looks only at the text, never at DNS. That is deliberate: the
// question is "where will an AGENT connect?", and a name that resolves to
// 127.0.1.1 on the server (Debian puts the machine's own hostname there)
// may well resolve to the right LAN address on the agents. A literal
// loopback address, on the other hand, is wrong for every remote agent.
//
// A "srv:<domain>" entry is never loopback: it names a DNS domain whose
// SRV records only the agents resolve.
func IsLoopbackAddr(addr string) bool {
	if _, ok := agentproto.SRVDomain(addr); ok {
		return false
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "localhost.localdomain" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}
