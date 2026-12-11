package agent

import (
	"strings"
	"testing"
)

func TestParseProxy(t *testing.T) {
	for _, ok := range []string{"", "env", "http://proxy:3128", "http://u:p@proxy:3128", "http://proxy"} {
		if _, err := ParseProxy(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://proxy:3128", "socks5://p:1", "proxy:3128", "http://", "http://p:1/path"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// Errors must not echo a password back (they end up in logs).
	if _, err := ParseProxy("http://u:hunter2@[bad"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error leaks or is missing: %v", err)
	}
}

func TestPreferredOrder(t *testing.T) {
	c := Config{Servers: []string{"a:1", "b:1", "c:1"}, LastGood: "b:1"}
	if got := strings.Join(c.preferred(), ","); got != "b:1,a:1,c:1" {
		t.Fatalf("got %s", got)
	}
	c.LastGood = "gone:1" // removed by set_servers
	if got := strings.Join(c.preferred(), ","); got != "a:1,b:1,c:1" {
		t.Fatalf("got %s", got)
	}
}
