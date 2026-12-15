package krb

// Skipping domain controllers that do not answer.
//
// The Kerberos library picks a KDC at random for every exchange and waits
// 5 seconds on one that is down before it tries the next. A logon is two
// or three exchanges, so one dead domain controller adds up to 15 seconds,
// by chance, to a connection that has a fixed time limit. It does not
// remember which one failed either. So we ask all of them first and hand
// the library a krb5.conf that names only those that answer.

import (
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
)

// kdcProbeTimeout bounds the TCP connect to each KDC. A domain controller
// on a working network accepts in milliseconds; this is only waited out
// when one is down.
var kdcProbeTimeout = 2 * time.Second

// liveConfPath returns path, or a copy of it that leaves out the KDCs of
// realm that do not accept a connection. It returns path itself when there
// is nothing to choose between (fewer than two KDCs), when all or none of
// them answer, and when the file cannot be read or understood, so that the
// Kerberos library reports the problem in its own words.
func liveConfPath(path, realm string) string {
	cfg, err := config.Load(path)
	if err != nil {
		return path
	}
	// Listed in the file, or else looked up in DNS, as the library does.
	listed := slices.ContainsFunc(cfg.Realms, func(r config.Realm) bool {
		return r.Realm == realm && len(r.KDC) > 0
	})
	_, byOrder, err := cfg.GetKDCs(realm, true)
	if err != nil || len(byOrder) < 2 {
		return path
	}
	kdcs := make([]string, 0, len(byOrder))
	for i := 1; i <= len(byOrder); i++ {
		kdcs = append(kdcs, byOrder[i])
	}

	up := make([]bool, len(kdcs))
	var wg sync.WaitGroup
	for i, addr := range kdcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", addr, kdcProbeTimeout)
			if err == nil {
				up[i] = true
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()

	var live []string
	dead := map[string]bool{}
	for i, addr := range kdcs {
		if up[i] {
			live = append(live, addr)
		} else {
			dead[addr] = true
		}
	}
	if len(live) == 0 || len(dead) == 0 {
		return path
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return path
	}
	var out string
	if listed {
		out = dropKDCs(string(text), dead)
	} else {
		slices.Sort(live) // DNS order varies; keep one file per set
		out = addKDCs(string(text), realm, live)
	}
	p, err := writeConf(out)
	if err != nil {
		return path
	}
	return p
}

// dropKDCs removes the "kdc = address" lines that name a dead KDC.
func dropKDCs(text string, dead map[string]bool) string {
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	for _, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "kdc" {
			if f := strings.Fields(value); len(f) > 0 {
				addr := strings.TrimSuffix(f[0], "*")
				if _, _, err := net.SplitHostPort(addr); err != nil {
					addr += ":88" // the library's default
				}
				if dead[addr] {
					continue
				}
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// addKDCs lists kdcs for realm in a file that left them to DNS: inside the
// realm's block if it has one, else in a new block, adding the [realms]
// section if that is missing too.
func addKDCs(text, realm string, kdcs []string) string {
	var entries strings.Builder
	for _, k := range kdcs {
		entries.WriteString("        kdc = " + k + "\n")
	}
	block := "    " + realm + " = {\n" + entries.String() + "    }\n"

	lines := strings.SplitAfter(text, "\n")
	section, header := "", -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = t
			if t == "[realms]" {
				header = i
			}
			continue
		}
		name, rest, ok := strings.Cut(t, "=")
		if section == "[realms]" && ok && strings.TrimSpace(name) == realm && strings.TrimSpace(rest) == "{" {
			return strings.Join(lines[:i+1], "") + entries.String() + strings.Join(lines[i+1:], "")
		}
	}
	if header >= 0 {
		return strings.Join(lines[:header+1], "") + block + strings.Join(lines[header+1:], "")
	}
	return text + "\n[realms]\n" + block
}
