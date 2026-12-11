package agent

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeResolver answers SRV lookups from a map and counts them.
type fakeResolver struct {
	mu    sync.Mutex
	recs  map[string][]*net.SRV // by domain
	err   map[string]error
	calls map[string]int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{recs: map[string][]*net.SRV{}, err: map[string]error{}, calls: map[string]int{}}
}

func (f *fakeResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if service != "patchwright" || proto != "tcp" {
		return "", nil, errors.New("unexpected service " + service + "/" + proto)
	}
	f.calls[name]++
	return "_patchwright._tcp." + name + ".", f.recs[name], f.err[name]
}

func (f *fakeResolver) set(domain string, err error, recs ...*net.SRV) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[domain], f.err[domain] = recs, err
}

func (f *fakeResolver) count(domain string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[domain]
}

// testDiscovery returns a discovery on f with a clock the test moves.
func testDiscovery(f *fakeResolver) (*discovery, *time.Time) {
	d := newDiscovery(f, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	return d, &now
}

func joined(cands []candidate) string {
	var parts []string
	for _, c := range cands {
		p := c.addr
		if c.via != "" {
			p += "<" + c.via
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ",")
}

func TestPreferredOrder(t *testing.T) {
	d, _ := testDiscovery(newFakeResolver())
	ctx := context.Background()
	servers := []string{"a:1", "b:1", "c:1"}
	if got := joined(d.expand(ctx, servers, "b:1", "")); got != "b:1,a:1,c:1" {
		t.Fatalf("got %s", got)
	}
	// removed by set_servers
	if got := joined(d.expand(ctx, servers, "gone:1", "")); got != "a:1,b:1,c:1" {
		t.Fatalf("got %s", got)
	}
}

func TestSRVExpandedInPlace(t *testing.T) {
	f := newFakeResolver()
	// DNS order (priority, then weighted shuffle) is the resolver's job;
	// the agent must keep it. Trailing dots go; "." and port 0 records
	// are dropped; duplicates of earlier entries keep their first place.
	f.set("corp.test", nil,
		&net.SRV{Target: "gw2.corp.test.", Port: 8443, Priority: 10},
		&net.SRV{Target: ".", Port: 8443, Priority: 10},
		&net.SRV{Target: "gw1.corp.test.", Port: 0, Priority: 10},
		&net.SRV{Target: "gw1.corp.test.", Port: 9443, Priority: 20},
		&net.SRV{Target: "a", Port: 1, Priority: 30},
	)
	d, _ := testDiscovery(f)
	ctx := context.Background()
	servers := []string{"a:1", "srv:corp.test", "z:1"}
	want := "a:1,gw2.corp.test:8443<srv:corp.test,gw1.corp.test:9443<srv:corp.test,z:1"
	if got := joined(d.expand(ctx, servers, "", "")); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// The last good SRV target goes first, while DNS still lists it.
	want = "gw1.corp.test:9443<srv:corp.test,a:1,gw2.corp.test:8443<srv:corp.test,z:1"
	if got := joined(d.expand(ctx, servers, "gw1.corp.test:9443", "srv:corp.test")); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// One that DNS no longer lists is not tried at all.
	want = "a:1,gw2.corp.test:8443<srv:corp.test,gw1.corp.test:9443<srv:corp.test,z:1"
	if got := joined(d.expand(ctx, servers, "old.corp.test:8443", "srv:corp.test")); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSRVCache(t *testing.T) {
	f := newFakeResolver()
	f.set("corp.test", nil, &net.SRV{Target: "gw1.", Port: 1})
	d, now := testDiscovery(f)
	ctx := context.Background()
	servers := []string{"srv:corp.test"}
	d.expand(ctx, servers, "", "")
	*now = now.Add(srvCacheTTL - time.Second)
	if got := joined(d.expand(ctx, servers, "", "")); got != "gw1:1<srv:corp.test" || f.count("corp.test") != 1 {
		t.Fatalf("within TTL: got %s after %d lookups", got, f.count("corp.test"))
	}
	f.set("corp.test", nil, &net.SRV{Target: "gw2.", Port: 2})
	*now = now.Add(2 * time.Second)
	if got := joined(d.expand(ctx, servers, "", "")); got != "gw2:2<srv:corp.test" || f.count("corp.test") != 2 {
		t.Fatalf("after TTL: got %s after %d lookups", got, f.count("corp.test"))
	}

	// All targets failed: look up again soon, but not in a tight loop.
	d.refreshSoon("srv:corp.test")
	d.expand(ctx, servers, "", "")
	if f.count("corp.test") != 2 {
		t.Fatalf("re-lookup sooner than srvMinRefresh")
	}
	*now = now.Add(srvMinRefresh)
	d.expand(ctx, servers, "", "")
	if f.count("corp.test") != 3 {
		t.Fatalf("no re-lookup after refreshSoon: %d lookups", f.count("corp.test"))
	}
}

func TestSRVStaleOnError(t *testing.T) {
	f := newFakeResolver()
	f.set("corp.test", nil, &net.SRV{Target: "gw1.", Port: 1})
	d, now := testDiscovery(f)
	ctx := context.Background()
	servers := []string{"srv:corp.test", "static:1"}
	d.expand(ctx, servers, "", "")

	f.set("corp.test", &net.DNSError{Err: "server misbehaving", IsTemporary: true})
	*now = now.Add(srvCacheTTL)
	if got := joined(d.expand(ctx, servers, "", "")); got != "gw1:1<srv:corp.test,static:1" {
		t.Fatalf("stale result not kept: %s", got)
	}
	if d.lookupErrors() == nil {
		t.Fatal("lookup error not recorded")
	}
	// The failed lookup is retried after srvRetryAfterError, not at once.
	d.expand(ctx, servers, "", "")
	if f.count("corp.test") != 2 {
		t.Fatalf("%d lookups", f.count("corp.test"))
	}
	*now = now.Add(srvRetryAfterError)
	f.set("corp.test", nil, &net.SRV{Target: "gw3.", Port: 3})
	if got := joined(d.expand(ctx, servers, "", "")); got != "gw3:3<srv:corp.test,static:1" {
		t.Fatalf("after recovery: %s", got)
	}
	if d.lookupErrors() != nil {
		t.Fatal("error kept after a successful lookup")
	}
}

func TestSRVFailureFallsThrough(t *testing.T) {
	f := newFakeResolver()
	f.set("corp.test", &net.DNSError{Err: "no such host", IsNotFound: true})
	d, _ := testDiscovery(f)
	ctx := context.Background()
	servers := []string{"srv:corp.test", "static:1"}
	if got := joined(d.expand(ctx, servers, "", "")); got != "static:1" {
		t.Fatalf("got %s", got)
	}
	// An answer with no usable record counts as a failure too.
	f.set("other.test", nil, &net.SRV{Target: ".", Port: 0})
	if got := joined(d.expand(ctx, []string{"srv:other.test", "static:1"}, "", "")); got != "static:1" || d.lookupErrors() == nil {
		t.Fatalf("got %s, errors %v", got, d.lookupErrors())
	}

	// After a restart during a DNS outage, the last good target found
	// through the entry is still tried in its place.
	d2, _ := testDiscovery(f)
	if got := joined(d2.expand(ctx, servers, "gw1:1", "srv:corp.test")); got != "gw1:1<srv:corp.test,static:1" {
		t.Fatalf("got %s", got)
	}
	// Only a srv-only list with nothing resolved yields no candidates;
	// Run then waits for the next lookup.
	d3, now := testDiscovery(f)
	if cands := d3.expand(ctx, []string{"srv:corp.test"}, "", ""); len(cands) != 0 {
		t.Fatalf("got %v", cands)
	}
	if got := d3.nextLookup().Sub(*now); got != srvRetryAfterError {
		t.Fatalf("next lookup in %v", got)
	}
}

func TestPickAndAllWaiting(t *testing.T) {
	now := time.Now()
	cands := []candidate{{addr: "a:1"}, {addr: "t1:1", via: "srv:x"}, {addr: "t2:1", via: "srv:x"}}
	states := map[string]*addrState{"gone:1": {}}
	c, wait := pick(cands, states, now)
	if c.addr != "a:1" || wait != 0 || states["gone:1"] != nil {
		t.Fatalf("pick %v %v", c, wait)
	}
	states["a:1"].next = now.Add(time.Minute)
	states["t1:1"] = &addrState{next: now.Add(time.Second)}
	if allWaiting(cands, "srv:x", states, now) {
		t.Fatal("t2 untried, yet all waiting")
	}
	if c, _ := pick(cands, states, now); c.addr != "t2:1" || c.via != "srv:x" {
		t.Fatalf("pick %v", c)
	}
	states["t2:1"].next = now.Add(2 * time.Second)
	if !allWaiting(cands, "srv:x", states, now) {
		t.Fatal("all targets failed, but not reported")
	}
	if _, wait := pick(cands, states, now); wait != time.Second {
		t.Fatalf("wait %v", wait)
	}
	if c, wait := pick(nil, states, now); c.addr != "" || wait != 0 {
		t.Fatalf("empty pick %v %v", c, wait)
	}
}

func TestSetServersKeepsSRVLastGood(t *testing.T) {
	a := &Agent{Config: &Config{Dir: t.TempDir(), AgentID: "agt_x",
		Servers: []string{"srv:corp.test"}, LastGood: "gw1:1", LastGoodVia: "srv:corp.test"}}
	a.Log = slog.New(slog.DiscardHandler)
	if err := a.SetServers([]string{"new:1", "srv:corp.test"}); err != nil {
		t.Fatal(err)
	}
	if a.Config.LastGood != "gw1:1" || a.Config.LastGoodVia != "srv:corp.test" {
		t.Fatalf("lost last good: %+v", a.Config)
	}
	if err := a.SetServers([]string{"new:1"}); err != nil {
		t.Fatal(err)
	}
	if a.Config.LastGood != "" || a.Config.LastGoodVia != "" {
		t.Fatalf("kept last good of a removed entry: %+v", a.Config)
	}
	if !slices.Equal(a.Config.Servers, []string{"new:1"}) {
		t.Fatalf("servers %v", a.Config.Servers)
	}
}
