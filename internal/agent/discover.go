package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
)

// DNS discovery: a gateway address list entry "srv:<domain>" stands for
// the targets of the SRV records _patchwright._tcp.<domain>, see
// docs/agent.md "DNS discovery" and decision #38.
//
// Go's resolver does not expose record TTLs, so results are cached for a
// fixed srvCacheTTL. A lookup that fails keeps the previous result in use
// (stale-on-error): a DNS hiccup must never take the agent off a gateway
// that still works.
const (
	// srvCacheTTL is how long a successful lookup is used before the
	// next pass through the address list looks it up again.
	srvCacheTTL = 5 * time.Minute
	// srvRetryAfterError is how long after a failed lookup the next one
	// is tried. Meanwhile the stale result (or nothing) is used.
	srvRetryAfterError = 30 * time.Second
	// srvMinRefresh is the shortest gap between two lookups of the same
	// domain, even when every target has failed and a re-lookup was
	// requested at once (refreshSoon). It keeps an agent whose targets
	// all fail fast from querying DNS in a tight loop.
	srvMinRefresh = 5 * time.Second
	// srvLookupTimeout bounds one lookup.
	srvLookupTimeout = 10 * time.Second
)

// Resolver looks up SRV records. *net.Resolver (net.DefaultResolver)
// implements it; tests pass a fake.
//
// net.Resolver.LookupSRV returns the records already in RFC 2782 order:
// sorted by priority, and within one priority shuffled at random in
// proportion to the weights. Each lookup shuffles anew, which is what
// spreads a fleet across equal-priority gateways.
type Resolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (cname string, addrs []*net.SRV, err error)
}

// candidate is one dialable address in preference order.
type candidate struct {
	addr string // host:port to dial
	// via is the "srv:<domain>" entry this address was discovered
	// through, "" for an address that was configured directly.
	via string
}

// srvResult is the cached lookup of one srv entry.
type srvResult struct {
	targets []string  // host:port, in the order DNS gave them
	have    bool      // a lookup has succeeded at least once
	next    time.Time // look it up again from this time on
	last    time.Time // when the last lookup ran
	err     error     // the last lookup's error, nil after a success
}

// discovery expands srv entries and caches the results. It is safe for
// concurrent use.
type discovery struct {
	resolver Resolver
	log      *slog.Logger
	now      func() time.Time

	mu    sync.Mutex
	cache map[string]*srvResult // by entry ("srv:corp.example.com")
}

func newDiscovery(r Resolver, log *slog.Logger) *discovery {
	if r == nil {
		r = net.DefaultResolver
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &discovery{resolver: r, log: log, now: time.Now, cache: map[string]*srvResult{}}
}

// expand turns the configured list into dialable addresses, in
// preference order:
//
//   - lastGood first, if it is one of the expanded addresses (it is the
//     resolved host:port that last worked, also for srv entries);
//   - then the configured order, each srv entry replaced in place by its
//     targets in DNS order.
//
// An srv entry whose lookup fails contributes its previous result; if it
// never resolved, it contributes lastGood when that was found through it
// (lastGoodVia), else nothing. Duplicates keep their first position.
func (d *discovery) expand(ctx context.Context, servers []string, lastGood, lastGoodVia string) []candidate {
	var out []candidate
	seen := map[string]bool{}
	add := func(addr, via string) {
		if !seen[addr] {
			seen[addr] = true
			out = append(out, candidate{addr: addr, via: via})
		}
	}
	for _, s := range servers {
		domain, ok := agentproto.SRVDomain(s)
		if !ok {
			add(s, "")
			continue
		}
		targets := d.targets(ctx, s, domain)
		if len(targets) == 0 && lastGood != "" && lastGoodVia == s {
			targets = []string{lastGood}
		}
		for _, t := range targets {
			add(t, s)
		}
	}
	for i, c := range out {
		if c.addr == lastGood && i > 0 {
			out = append([]candidate{c}, slices.Delete(out, i, i+1)...)
			break
		}
	}
	return out
}

// targets returns the (possibly cached or stale) targets of one srv entry.
func (d *discovery) targets(ctx context.Context, entry, domain string) []string {
	d.mu.Lock()
	r := d.cache[entry]
	if r == nil {
		r = &srvResult{}
		d.cache[entry] = r
	}
	now := d.now()
	if now.Before(r.next) {
		t := slices.Clone(r.targets)
		d.mu.Unlock()
		return t
	}
	// Claim this lookup so concurrent callers use the old result instead
	// of querying too.
	r.next, r.last = now.Add(srvRetryAfterError), now
	d.mu.Unlock()

	targets, err := d.lookup(ctx, domain)

	d.mu.Lock()
	defer d.mu.Unlock()
	r.err = err
	switch {
	case err == nil:
		r.targets, r.have, r.next = targets, true, d.now().Add(srvCacheTTL)
		d.log.Debug("gateway SRV lookup", "entry", entry, "targets", targets)
	case r.have:
		d.log.Warn("gateway SRV lookup failed; still using the previous result", "entry", entry, "err", err, "targets", r.targets, "retry_in", srvRetryAfterError)
	default:
		d.log.Warn("gateway SRV lookup failed; trying the other gateway addresses", "entry", entry, "err", err, "retry_in", srvRetryAfterError)
	}
	return slices.Clone(r.targets)
}

// lookup queries _patchwright._tcp.<domain> and returns the targets as
// host:port. Records with the target "." ("service not available here",
// RFC 2782) or port 0 are dropped; an answer with no usable record is an
// error, so a stale result is kept in its place. At most
// agentproto.MaxServers targets are used, the same bound as for a
// configured list.
func (d *discovery) lookup(ctx context.Context, domain string) ([]string, error) {
	lctx, cancel := context.WithTimeout(ctx, srvLookupTimeout)
	defer cancel()
	_, recs, err := d.resolver.LookupSRV(lctx, agentproto.SRVService, agentproto.SRVProto, domain)
	// net.Resolver may return the valid records together with an error
	// about others it had to drop; use the valid ones.
	var out []string
	for _, rec := range recs {
		host := strings.TrimSuffix(rec.Target, ".")
		if host == "" || rec.Port == 0 {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(int(rec.Port)))
		if !slices.Contains(out, addr) {
			out = append(out, addr)
		}
		if len(out) == agentproto.MaxServers {
			break
		}
	}
	if len(out) > 0 {
		if err != nil {
			d.log.Warn("gateway SRV lookup returned some unusable records", "domain", domain, "err", err)
		}
		return out, nil
	}
	if err == nil {
		err = &net.DNSError{Err: "no usable SRV records", Name: "_" + agentproto.SRVService + "._" + agentproto.SRVProto + "." + domain, IsNotFound: true}
	}
	return nil, err
}

// refreshSoon asks for entry to be looked up again on the next pass (but
// not sooner than srvMinRefresh after the last lookup). The agent calls it
// when every target of the entry has failed: the records may have changed.
func (d *discovery) refreshSoon(entry string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r := d.cache[entry]; r != nil {
		if soon := r.last.Add(srvMinRefresh); soon.Before(r.next) {
			r.next = soon
		}
	}
}

// nextLookup returns the earliest time a cached entry will be looked up
// again, or the zero time if nothing is cached.
func (d *discovery) nextLookup() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	var t time.Time
	for _, r := range d.cache {
		if t.IsZero() || r.next.Before(t) {
			t = r.next
		}
	}
	return t
}

// lookupErrors returns the errors of the srv entries whose last lookup
// failed, joined, or nil.
func (d *discovery) lookupErrors() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var errs []error
	for entry, r := range d.cache {
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", entry, r.err))
		}
	}
	return errors.Join(errs...)
}

// forget drops cached entries that are no longer configured.
func (d *discovery) forget(servers []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.cache {
		if !slices.Contains(servers, k) {
			delete(d.cache, k)
		}
	}
}
