package deploy

import (
	"bufio"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// HostState is what a server is running right now: the choices a settings
// form offers for a service list or a port list.
type HostState struct {
	Services []HostService `json:"services"`
	TCP      []int         `json:"tcp_ports"`
	UDP      []int         `json:"udp_ports"`
}

// HostService is one running service.
type HostService struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// The scripts only read. Each prints lines "service <name>|<description>",
// "tcp <port>" and "udp <port>".
const hostStateSH = `command -v systemctl >/dev/null 2>&1 || { echo "systemctl not found" >&2; exit 1; }
systemctl list-units --type=service --state=active --no-legend --plain 2>/dev/null | while read -r unit load active sub desc; do
  n=${unit%.service}; echo "service $n|$desc"
done
ports() {
  if command -v ss >/dev/null 2>&1; then ss -H -${1}ln 2>/dev/null; else netstat -${1}ln 2>/dev/null | grep -E '^(tcp|udp)'; fi |
    awk -v k=$1 '{n=split($4,a,":"); print (k=="t"?"tcp ":"udp ") a[n]}' | sort -u
}
ports t
ports u
`

const hostStatePS = `$ErrorActionPreference = 'Stop'
Get-Service | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { Write-Output ('service ' + $_.Name + '|' + $_.DisplayName) }
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique | ForEach-Object { Write-Output ('tcp ' + $_) }
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique | ForEach-Object { Write-Output ('udp ' + $_) }
`

// ParseHostState reads the output of the host-state scripts.
func ParseHostState(out string) HostState {
	var hs HostState
	tcp, udp := map[int]bool{}, map[int]bool{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		kind, rest, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok {
			continue
		}
		switch kind {
		case "service":
			name, desc, _ := strings.Cut(rest, "|")
			if serviceNameRE.MatchString(name) {
				hs.Services = append(hs.Services, HostService{Name: name, Description: strings.TrimSpace(desc)})
			}
		case "tcp", "udp":
			if p, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && p > 0 && p <= 65535 {
				if kind == "tcp" {
					tcp[p] = true
				} else {
					udp[p] = true
				}
			}
		}
	}
	for p := range tcp {
		hs.TCP = append(hs.TCP, p)
	}
	for p := range udp {
		hs.UDP = append(hs.UDP, p)
	}
	sort.Ints(hs.TCP)
	sort.Ints(hs.UDP)
	sort.Slice(hs.Services, func(i, j int) bool {
		return strings.ToLower(hs.Services[i].Name) < strings.ToLower(hs.Services[j].Name)
	})
	return hs
}

// HostState connects to the server and lists what is running. It changes
// nothing on the host.
func (v *Validator) HostState(ctx context.Context, serverID int64) (HostState, error) {
	var hs HostState
	out, err := v.run(ctx, serverID, 60*1e9, func(osFamily string) (transport.Shell, string, error) {
		if osFamily == "windows" {
			return transport.PowerShell, hostStatePS, nil
		}
		return transport.POSIX, hostStateSH, nil
	})
	if err != nil {
		return hs, fmt.Errorf("%w\n%s", err, strings.TrimSpace(out))
	}
	return ParseHostState(out), nil
}
