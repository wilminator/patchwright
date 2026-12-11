package kvm

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// shellQuote quotes s for a POSIX shell: inside single quotes nothing is
// special, so only the single quote itself needs handling. Every value
// that reaches a script (domain UUIDs, snapshot names, dataset names)
// goes through it, so a VM called "x; rm -rf /" stays a string.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// run executes a script on the host as root. The first line names the
// script ("# pw-script: kvm-<name>") for logs and so tests can route fake
// responses. LC_ALL=C keeps virsh output in English, which the parsers
// below rely on. A non-zero exit becomes an error carrying stderr (virsh
// and zfs explain themselves well there).
func (p *Provider) run(ctx context.Context, t transport.Transport, name, body string) (string, error) {
	script := fmt.Sprintf("# pw-script: kvm-%s\nexport LC_ALL=C\nURI=%s\n%s\n", name, shellQuote(p.settings.URI), body)
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Script: script, Sudo: true})
	if err != nil {
		return "", fmt.Errorf("kvm %s: %w", name, err)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		return string(res.Stdout), fmt.Errorf("kvm %s: exit %d: %s", name, res.ExitCode, msg)
	}
	return string(res.Stdout), nil
}

// VM is one libvirt domain as the host reports it.
type VM struct {
	UUID  string // lower case; stable across renames and host reboots
	Name  string
	State string // virsh state: "running", "shut off", "paused", ...
	MACs  []string
	IPs   []string // from the guest agent, DHCP leases of libvirt networks, or the host's ARP table
	// GuestHostname comes from the QEMU guest agent; "" without one.
	GuestHostname string
	// Agent: the domain has a guest agent channel and it is connected.
	Agent bool
	Disks []Disk
}

// Disk is one writable disk of a domain.
type Disk struct {
	Target string // guest device name, e.g. "vda"
	Type   string // libvirt disk type: file, block, volume, network
	Format string // driver type: qcow2, raw, ...
	Source string // file path or block device
}

// domainXML is the part of "virsh dumpxml" we read. XML is the one
// libvirt output meant for machines, so disks and NICs come from here
// rather than from the column layout of domblklist/domiflist.
type domainXML struct {
	Name    string `xml:"name"`
	UUID    string `xml:"uuid"`
	Devices struct {
		Disks []struct {
			Type   string `xml:"type,attr"`
			Device string `xml:"device,attr"`
			Driver struct {
				Type string `xml:"type,attr"`
			} `xml:"driver"`
			Source struct {
				File   string `xml:"file,attr"`
				Dev    string `xml:"dev,attr"`
				Pool   string `xml:"pool,attr"`
				Volume string `xml:"volume,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
			ReadOnly *struct{} `xml:"readonly"`
		} `xml:"disk"`
		Interfaces []struct {
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
		} `xml:"interface"`
		Channels []struct {
			Target struct {
				Name  string `xml:"name,attr"`
				State string `xml:"state,attr"`
			} `xml:"target"`
		} `xml:"channel"`
	} `xml:"devices"`
}

// listScript prints, for every domain, its dominfo and XML and, for
// running ones, addresses and the guest hostname, between marker lines.
// One script (one SSH round trip) for the whole host. Guest agent calls
// are wrapped in timeout because a configured but dead agent can block.
const listScript = `for u in $(virsh -q -c "$URI" list --all --uuid); do
echo "===PW-DOM $u"
echo "===PW-SEC info"; virsh -q -c "$URI" dominfo "$u" 2>/dev/null
echo "===PW-SEC xml"; virsh -q -c "$URI" dumpxml "$u" 2>/dev/null
if [ "$(virsh -q -c "$URI" domstate "$u" 2>/dev/null)" = running ]; then
echo "===PW-SEC addr"
virsh -q -c "$URI" domifaddr "$u" --source lease 2>/dev/null
virsh -q -c "$URI" domifaddr "$u" --source arp 2>/dev/null
timeout 10 virsh -q -c "$URI" domifaddr "$u" --source agent 2>/dev/null
echo "===PW-SEC hostname"
timeout 10 virsh -q -c "$URI" domhostname "$u" --source agent 2>/dev/null || timeout 10 virsh -q -c "$URI" qemu-agent-command "$u" '{"execute":"guest-get-host-name"}' 2>/dev/null
fi
done`

// ListVMs returns every domain on the host (running or not).
func (p *Provider) ListVMs(ctx context.Context) ([]VM, error) {
	var out []VM
	err := p.with(ctx, func(t transport.Transport) error {
		s, err := p.run(ctx, t, "list", listScript)
		if err != nil {
			return err
		}
		out, err = parseList(s)
		return err
	})
	return out, err
}

func parseList(s string) ([]VM, error) {
	var vms []VM
	var cur *VM
	sec := ""
	var buf []string
	flush := func() error {
		if cur == nil {
			return nil
		}
		if err := applySection(cur, sec, buf); err != nil {
			return err
		}
		buf = nil
		return nil
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(line, "===PW-DOM "):
			if err := flush(); err != nil {
				return nil, err
			}
			vms = append(vms, VM{UUID: strings.ToLower(strings.TrimSpace(line[len("===PW-DOM "):]))})
			cur, sec = &vms[len(vms)-1], ""
		case strings.HasPrefix(line, "===PW-SEC "):
			if err := flush(); err != nil {
				return nil, err
			}
			sec = strings.TrimSpace(line[len("===PW-SEC "):])
		default:
			buf = append(buf, line)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return vms, sc.Err()
}

func applySection(vm *VM, sec string, lines []string) error {
	switch sec {
	case "info":
		for _, l := range lines {
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Name":
				vm.Name = strings.TrimSpace(v)
			case "State":
				vm.State = strings.TrimSpace(v)
			}
		}
	case "xml":
		if len(lines) == 0 {
			return nil
		}
		d, err := parseDomainXML(strings.Join(lines, "\n"))
		if err != nil {
			return fmt.Errorf("kvm: domain %s: %w", vm.UUID, err)
		}
		if vm.Name == "" {
			vm.Name = d.Name
		}
		vm.MACs, vm.Agent, vm.Disks = d.MACs, d.Agent, d.Disks
	case "addr":
		vm.IPs = parseDomIfAddr(lines)
	case "hostname":
		vm.GuestHostname = parseHostname(lines)
	}
	return nil
}

// parsedDomain is the useful part of a domain's XML.
type parsedDomain struct {
	Name  string
	UUID  string
	MACs  []string
	Agent bool
	Disks []Disk
}

func parseDomainXML(s string) (parsedDomain, error) {
	var d domainXML
	if err := xml.Unmarshal([]byte(s), &d); err != nil {
		return parsedDomain{}, fmt.Errorf("parse dumpxml: %w", err)
	}
	out := parsedDomain{Name: d.Name, UUID: strings.ToLower(d.UUID)}
	for _, i := range d.Devices.Interfaces {
		if i.MAC.Address != "" {
			out.MACs = append(out.MACs, strings.ToLower(i.MAC.Address))
		}
	}
	for _, c := range d.Devices.Channels {
		// libvirt sets state="connected" in the live XML while the agent
		// inside the guest has the channel open.
		if c.Target.Name == "org.qemu.guest_agent.0" && c.Target.State == "connected" {
			out.Agent = true
		}
	}
	for _, x := range d.Devices.Disks {
		// CD-ROMs, floppies and read-only disks don't change during a
		// patch and often can't be snapshotted (ISO on an NFS share).
		if x.Device != "disk" || x.ReadOnly != nil {
			continue
		}
		src := x.Source.File
		if src == "" {
			src = x.Source.Dev
		}
		if x.Type == "volume" {
			src = x.Source.Pool + "/" + x.Source.Volume
		}
		out.Disks = append(out.Disks, Disk{Target: x.Target.Dev, Type: x.Type, Format: x.Driver.Type, Source: src})
	}
	return out, nil
}

// parseDomIfAddr reads "virsh domifaddr" tables:
//
//	Name       MAC address          Protocol     Address
//	-------------------------------------------------------------------------------
//	vnet0      52:54:00:4b:1c:9e    ipv4         192.168.122.31/24
//	-          -                    ipv6         fe80::5054:ff:fe4b:1c9e/64
//
// (-q drops the header on newer virsh but not older ones, so both are
// handled.) Loopback and link-local addresses are dropped: the agent
// reports "lo", and fe80:: is never how Patchwright reaches a guest.
func parseDomIfAddr(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] == "Name" || strings.HasPrefix(f[0], "---") {
			continue
		}
		a, _, _ := strings.Cut(f[len(f)-1], "/")
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	return out
}

// parseHostname reads either "virsh domhostname" (a bare name) or the raw
// guest agent reply {"return":{"host-name":"web1"}} (older libvirt whose
// domhostname has no --source agent).
func parseHostname(lines []string) string {
	s := strings.TrimSpace(strings.Join(lines, "\n"))
	if strings.HasPrefix(s, "{") {
		var r struct {
			Return struct {
				HostName string `json:"host-name"`
			} `json:"return"`
		}
		if json.Unmarshal([]byte(s), &r) == nil {
			return strings.ToLower(r.Return.HostName)
		}
		return ""
	}
	if strings.ContainsAny(s, " \n\t") {
		return ""
	}
	return strings.ToLower(s)
}
