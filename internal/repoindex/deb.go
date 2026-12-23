package repoindex

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// DebPackage is one stanza of a Debian/Ubuntu Packages index.
type DebPackage struct {
	Name     string
	Version  string
	Arch     string
	Filename string // path relative to the archive root
	Size     int64
	SHA256   string
}

// ParseDebPackages reads an uncompressed Packages index (RFC 822 stanzas
// separated by blank lines). Unknown fields are ignored.
func ParseDebPackages(r io.Reader) ([]DebPackage, error) {
	var out []DebPackage
	var cur DebPackage
	flush := func() {
		if cur.Name != "" && cur.Version != "" {
			out = append(out, cur)
		}
		cur = DebPackage{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation of a multi-line field (Description)
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			cur.Name = v
		case "Version":
			cur.Version = v
		case "Architecture":
			cur.Arch = v
		case "Filename":
			cur.Filename = v
		case "Size":
			cur.Size, _ = strconv.ParseInt(v, 10, 64)
		case "SHA256":
			cur.SHA256 = v
		}
	}
	flush()
	return out, sc.Err()
}

// InstalledPackage is the minimum the matcher needs from an inventory.
type InstalledPackage struct{ Name, Version, Arch string }

// DebUpdate is a newer version found in a repository index.
type DebUpdate struct {
	Name       string
	Arch       string
	Installed  string
	Available  DebPackage
	Repository string // which index it came from (suite/component)
}

// FindDebUpdates returns, for each installed package, the newest version in
// the given indexes that is greater than the installed one. indexes maps a
// repository label (for example "noble-security/main") to its packages.
// Packages are matched on name and architecture; "all" matches any.
func FindDebUpdates(installed []InstalledPackage, indexes map[string][]DebPackage) []DebUpdate {
	type key struct{ name, arch string }
	best := map[key]DebUpdate{}
	have := map[key]InstalledPackage{}
	for _, p := range installed {
		have[key{p.Name, p.Arch}] = p
	}
	for repo, pkgs := range indexes {
		for _, p := range pkgs {
			ip, ok := have[key{p.Name, p.Arch}]
			if !ok {
				continue
			}
			if CompareDeb(p.Version, ip.Version) <= 0 {
				continue
			}
			k := key{p.Name, p.Arch}
			if cur, ok := best[k]; ok && CompareDeb(cur.Available.Version, p.Version) >= 0 {
				continue
			}
			best[k] = DebUpdate{Name: p.Name, Arch: p.Arch, Installed: ip.Version, Available: p, Repository: repo}
		}
	}
	out := make([]DebUpdate, 0, len(best))
	for _, u := range best {
		out = append(out, u)
	}
	sortDeb(out)
	return out
}

func sortDeb(u []DebUpdate) {
	for i := 1; i < len(u); i++ {
		for j := i; j > 0 && (u[j].Name < u[j-1].Name || (u[j].Name == u[j-1].Name && u[j].Arch < u[j-1].Arch)); j-- {
			u[j], u[j-1] = u[j-1], u[j]
		}
	}
}
