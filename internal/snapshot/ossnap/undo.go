package ossnap

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// NeedsOldVersions reports whether reverting with method m downloads the
// previous package versions again, so it only works while the repositories
// still carry them.
func NeedsOldVersions(m Method) bool {
	return m == MethodPackageVersions || m == MethodDNFHistory
}

// keepsOldKernel are packages dnf installs next to the old version instead
// of replacing it. Undoing their update removes the new one; nothing is
// downloaded.
var keepsOldKernel = map[string]bool{
	"kernel": true, "kernel-core": true, "kernel-modules": true,
	"kernel-modules-core": true, "kernel-modules-extra": true, "kernel-devel": true,
}

// MissingVersions returns the names of the updates whose installed version
// the repositories no longer offer, so a package-level revert could not put
// it back. driver is the osdriver name (apt, dnf, yum, zypper). It changes
// nothing on the host and expects fresh package lists.
func MissingVersions(ctx context.Context, t transport.Transport, driver string, ups []model.Update) ([]string, error) {
	want := map[string]string{} // name -> installed version
	var names []string
	for _, u := range ups {
		if u.CurrentVersion == "" || (driver != "apt" && driver != "zypper" && keepsOldKernel[u.Name]) {
			continue // newly installed: undone by removing it
		}
		if _, ok := want[u.Name]; !ok {
			names = append(names, shq(u.Name))
		}
		want[u.Name] = noEpoch0(u.CurrentVersion)
	}
	if len(names) == 0 {
		return nil, nil
	}
	list := strings.Join(names, " ")
	var script string
	var parse func(string) [][2]string
	switch driver {
	case "apt":
		// madison reads the package lists only, not what is installed.
		script, parse = "apt-cache madison "+list, parseTable(0, 1)
	case "zypper":
		script, parse = "LC_ALL=C zypper --non-interactive --quiet search -s --match-exact -t package "+list+" || [ $? -eq 104 ]", parseZypperVersions // 104: none found
	case "dnf":
		script, parse = `dnf -q repoquery --showduplicates --qf '%{name}|%{evr}\n' `+list, parseTable(0, 1)
	case "yum":
		script, parse = "yum -q --showduplicates list available "+list+" || [ $? -eq 1 ]", parseYumVersions // 1: none found
	default:
		return nil, fmt.Errorf("cannot list old package versions with %q", driver)
	}
	out, err := runSh(ctx, t, script)
	if err != nil {
		return nil, fmt.Errorf("list the package versions still in the repositories: %w", err)
	}
	have := map[string]bool{}
	for _, nv := range parse(out) {
		have[nv[0]+" "+noEpoch0(nv[1])] = true
	}
	var missing []string
	for n, v := range want {
		if !have[n+" "+v] {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func noEpoch0(v string) string { return strings.TrimPrefix(v, "0:") }

// parseTable reads "a | b | c" lines and returns columns name and version.
func parseTable(name, version int) func(string) [][2]string {
	return func(out string) (nvs [][2]string) {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Split(line, "|")
			if len(f) > max(name, version) {
				nvs = append(nvs, [2]string{strings.TrimSpace(f[name]), strings.TrimSpace(f[version])})
			}
		}
		return nvs
	}
}

// parseZypperVersions reads "S | Name | Type | Version | Arch | Repository".
// "(System Packages)" marks an installed version no repository offers.
func parseZypperVersions(out string) [][2]string {
	var keep []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "(System Packages)") {
			keep = append(keep, line)
		}
	}
	return parseTable(1, 3)(strings.Join(keep, "\n"))
}

// parseYumVersions reads "name.arch version repo" triples. yum breaks long
// rows over several lines, so it goes by words and not by lines.
func parseYumVersions(out string) (nvs [][2]string) {
	out = strings.Replace(out, "Available Packages", "", 1)
	w := strings.Fields(out)
	for i := 0; i+2 < len(w); i += 3 {
		name := w[i]
		if dot := strings.LastIndex(name, "."); dot > 0 {
			name = name[:dot]
		}
		nvs = append(nvs, [2]string{name, w[i+1]})
	}
	return nvs
}
