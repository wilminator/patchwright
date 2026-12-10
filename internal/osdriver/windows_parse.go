package osdriver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

// This file holds the pure parsing half of the Windows driver: functions
// that turn script output into Go values. They never touch a transport, so
// the fixtures in testdata/windows-* cover them without a Windows machine.

// winExtractJSON returns the JSON document between the last pair of marker
// lines in a script's stdout. Taking the last pair means that if something
// (a profile, a module) also prints markers first, the script's own output
// still wins.
func winExtractJSON(stdout []byte) ([]byte, bool) {
	s := string(stdout)
	begin := strings.LastIndex(s, winBeginMarker)
	if begin < 0 {
		return nil, false
	}
	rest := s[begin+len(winBeginMarker):]
	end := strings.Index(rest, winEndMarker)
	if end < 0 {
		return nil, false
	}
	payload := strings.TrimSpace(rest[:end])
	payload = strings.TrimPrefix(payload, "\ufeff") // UTF-8 BOM, if a file was echoed
	if payload == "" {
		return nil, false
	}
	return []byte(payload), true
}

// winList decodes a JSON value that "should" be an array but may arrive in
// any of the shapes Windows PowerShell produces:
//
//   - a normal array: [a, b]
//   - a bare value: PowerShell 4 often unwraps a one-element array to the
//     element itself, so ["KB1"] arrives as "KB1"
//   - null: an empty collection can become null
//   - {"value": [...], "Count": n}: an array wrapped in a PSObject (seen on
//     PowerShell 4/5 when an array went through the pipeline)
type winList[T any] []T

func (l *winList[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*l = nil
		return nil
	case b[0] == '[':
		var items []T
		if err := json.Unmarshal(b, &items); err != nil {
			return err
		}
		*l = items
		return nil
	case b[0] == '{':
		var wrapped struct {
			Value json.RawMessage `json:"value"`
			Count *int            `json:"Count"`
		}
		if err := json.Unmarshal(b, &wrapped); err == nil && wrapped.Count != nil && len(wrapped.Value) > 0 {
			return l.UnmarshalJSON(wrapped.Value)
		}
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = winList[T]{one}
	return nil
}

// --- Detect ---

type winOSJSON struct {
	Caption     string `json:"caption"`
	Version     string `json:"version"`
	BuildNumber string `json:"buildNumber"`
}

// ParseWindowsOS parses detect.ps1 output (Win32_OperatingSystem) into an
// OSInfo. Version is the kernel version such as "10.0.20348"; Server 2012 R2
// reports "6.3.9600".
func ParseWindowsOS(stdout []byte) (OSInfo, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return OSInfo{}, fmt.Errorf("windows detect: no result in output")
	}
	var v winOSJSON
	if err := json.Unmarshal(payload, &v); err != nil {
		return OSInfo{}, fmt.Errorf("windows detect: %w", err)
	}
	if v.Version == "" {
		return OSInfo{}, fmt.Errorf("windows detect: missing version")
	}
	return OSInfo{
		Family:  "windows",
		ID:      "windows",
		Version: v.Version,
		Name:    strings.TrimSpace(v.Caption),
	}, nil
}

// --- Inventory ---

// WindowsUpdateSource is where the Windows Update Agent gets updates from.
// Patchwright never changes it (docs/decisions.md #2); it only reports it so
// an admin can see why two servers offer different updates.
type WindowsUpdateSource struct {
	// WSUSServer is the WUServer policy value, e.g. "http://wsus01:8530".
	WSUSServer string `json:"wsus_server"`
	// StatusServer is WUStatusServer, where clients report status.
	StatusServer string `json:"wsus_status_server"`
	// UseWSUS is the AU\UseWUServer policy. A WUServer value with
	// UseWUServer=0 is ignored by Windows, so both are needed.
	UseWSUS bool `json:"use_wsus"`
}

// String describes the source in one line, e.g. for the server page.
func (s WindowsUpdateSource) String() string {
	if s.UseWSUS && s.WSUSServer != "" {
		return "wsus:" + s.WSUSServer
	}
	return "windows-update"
}

// WindowsInventory is everything inventory.ps1 reports.
type WindowsInventory struct {
	Packages     []model.Package
	UpdateSource WindowsUpdateSource
}

type winInventoryJSON struct {
	Packages winList[struct {
		Name            string `json:"name"`
		Version         string `json:"version"`
		Publisher       string `json:"publisher"`
		Arch            string `json:"arch"`
		SystemComponent bool   `json:"systemComponent"`
		ParentKey       string `json:"parentKey"`
	}] `json:"packages"`
	Hotfixes winList[struct {
		ID          string `json:"id"`
		Description string `json:"description"`
	}] `json:"hotfixes"`
	WSUS struct {
		WUServer     string `json:"wuServer"`
		StatusServer string `json:"statusServer"`
		UseWUServer  bool   `json:"useWUServer"`
	} `json:"wsus"`
}

// ParseWindowsInventory parses inventory.ps1 output.
//
// It mirrors what Programs and Features shows: entries marked
// SystemComponent=1 (hidden sub-components such as individual MSI parts)
// and entries with a ParentKeyName (old-style updates attached to a
// product) are skipped, otherwise every runtime appears several times.
// Hotfixes become packages with Source "hotfix" and the KB as the name.
// The result is sorted and de-duplicated so scans diff cleanly.
func ParseWindowsInventory(stdout []byte) (WindowsInventory, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return WindowsInventory{}, fmt.Errorf("windows inventory: no result in output")
	}
	var v winInventoryJSON
	if err := json.Unmarshal(payload, &v); err != nil {
		return WindowsInventory{}, fmt.Errorf("windows inventory: %w", err)
	}
	seen := map[model.Package]bool{}
	var pkgs []model.Package
	add := func(p model.Package) {
		if !seen[p] {
			seen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	for _, p := range v.Packages {
		if p.SystemComponent || p.ParentKey != "" || strings.TrimSpace(p.Name) == "" {
			continue
		}
		add(model.Package{Name: strings.TrimSpace(p.Name), Version: strings.TrimSpace(p.Version), Arch: p.Arch, Source: "registry"})
	}
	for _, h := range v.Hotfixes {
		id := strings.ToUpper(strings.TrimSpace(h.ID))
		if id == "" {
			continue
		}
		add(model.Package{Name: id, Source: "hotfix"})
	}
	sort.Slice(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.Source != b.Source {
			return a.Source > b.Source // registry before hotfix
		}
		if !strings.EqualFold(a.Name, b.Name) {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Arch < b.Arch
	})
	return WindowsInventory{
		Packages: pkgs,
		UpdateSource: WindowsUpdateSource{
			WSUSServer:   v.WSUS.WUServer,
			StatusServer: v.WSUS.StatusServer,
			UseWSUS:      v.WSUS.UseWUServer,
		},
	}, nil
}

// --- Available updates ---

// Windows Update category GUIDs that mark an update as security relevant.
// GUIDs are used in preference to names because names are localized.
const (
	winCatSecurityUpdates = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	winCatCriticalUpdates = "e6cf1350-c01b-414d-a61f-263d14d133b4"
)

// winUpdateJSON is one update as ConvertTo-PWUpdate (common.ps1) emits it.
// The install worker adds the result fields.
type winUpdateJSON struct {
	Title          string          `json:"title"`
	UpdateID       string          `json:"updateId"`
	KBs            winList[string] `json:"kbs"`
	Severity       string          `json:"severity"`
	Categories     winList[string] `json:"categories"`
	CategoryIDs    winList[string] `json:"categoryIds"`
	RebootBehavior int             `json:"rebootBehavior"`
	// Install results (install-worker.ps1 only).
	ResultCode     int    `json:"resultCode"`
	HResult        string `json:"hresult"`
	RebootRequired bool   `json:"rebootRequired"`
	Error          string `json:"error"`
}

// security reports whether the update is in the Security Updates or
// Critical Updates category, by GUID or (for older fixtures) English name.
func (u winUpdateJSON) security() bool {
	for _, id := range u.CategoryIDs {
		id = strings.ToLower(strings.Trim(id, "{} "))
		if id == winCatSecurityUpdates || id == winCatCriticalUpdates {
			return true
		}
	}
	for _, c := range u.Categories {
		if c == "Security Updates" || c == "Critical Updates" {
			return true
		}
	}
	return false
}

// toModel converts to the shared Update type. Windows updates have no
// "versions"; the KB number is the identity, so it is used as Name (falling
// back to the title for the rare update without a KB, e.g. some drivers).
func (u winUpdateJSON) toModel() model.Update {
	m := model.Update{
		Name:         strings.TrimSpace(u.Title),
		Title:        strings.TrimSpace(u.Title),
		Security:     u.security(),
		Severity:     winSeverity(u.Severity),
		RebootLikely: u.RebootBehavior > 0, // 1 = always requires, 2 = can request
	}
	for _, kb := range u.KBs {
		kb = strings.TrimSpace(kb)
		if kb == "" {
			continue
		}
		m.KB = "KB" + strings.TrimPrefix(strings.ToUpper(kb), "KB")
		m.Name = m.KB
		break
	}
	return m
}

// winSeverity normalizes MsrcSeverity. WUA uses exactly the model's
// vocabulary (Critical, Important, Moderate, Low); anything else, including
// "Unspecified", becomes "".
func winSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "important":
		return "Important"
	case "moderate":
		return "Moderate"
	case "low":
		return "Low"
	}
	return ""
}

// ParseWindowsUpdates parses updates.ps1 output (a WUA search).
func ParseWindowsUpdates(stdout []byte) ([]model.Update, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return nil, fmt.Errorf("windows updates: no result in output")
	}
	var v struct {
		ResultCode int                    `json:"resultCode"`
		Updates    winList[winUpdateJSON] `json:"updates"`
	}
	if err := json.Unmarshal(payload, &v); err != nil {
		return nil, fmt.Errorf("windows updates: %w", err)
	}
	// OperationResultCode: 2 succeeded, 3 succeeded with errors; 4 failed,
	// 5 aborted. A failed search must not look like "fully patched".
	if v.ResultCode == 4 || v.ResultCode == 5 {
		return nil, fmt.Errorf("windows updates: search failed (result code %d)", v.ResultCode)
	}
	out := make([]model.Update, 0, len(v.Updates))
	for _, u := range v.Updates {
		out = append(out, u.toModel())
	}
	return out, nil
}

// --- Reboot required ---

// ParseWindowsRebootState parses pendingreboot.ps1 output into the
// Driver.RebootRequired shape: a yes/no and the human-readable reasons.
func ParseWindowsRebootState(stdout []byte) (bool, []string, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return false, nil, fmt.Errorf("windows reboot state: no result in output")
	}
	var v struct {
		CBS         bool   `json:"cbsRebootPending"`
		WU          bool   `json:"wuRebootRequired"`
		Renames     int    `json:"pendingFileRenames"`
		SysInfo     bool   `json:"systemInfoRebootRequired"`
		// SystemInfo can fail (WUA service disabled); the registry checks
		// still give an answer, so the error is not fatal.
		SysInfoErr string `json:"systemInfoError"`
	}
	if err := json.Unmarshal(payload, &v); err != nil {
		return false, nil, fmt.Errorf("windows reboot state: %w", err)
	}
	var reasons []string
	if v.CBS {
		reasons = append(reasons, "Component Based Servicing: RebootPending")
	}
	if v.WU {
		reasons = append(reasons, "Windows Update: RebootRequired")
	}
	if v.SysInfo {
		reasons = append(reasons, "Windows Update Agent: SystemInfo.RebootRequired")
	}
	// Pending file renames are also set by ordinary installers and AV
	// updates, so this reason is a weaker signal than the others; it is
	// still reported because the rename only happens at boot.
	if v.Renames > 0 {
		reasons = append(reasons, fmt.Sprintf("Session Manager: %d PendingFileRenameOperations entries", v.Renames))
	}
	return len(reasons) > 0, reasons, nil
}

// --- Install ---

// winInstallResultJSON is result.json written by install-worker.ps1.
type winInstallResultJSON struct {
	Installed      winList[winUpdateJSON] `json:"installed"`
	Failed         winList[winUpdateJSON] `json:"failed"`
	NotFound       winList[string]        `json:"notFound"`
	RebootRequired bool                   `json:"rebootRequired"`
	Error          string                 `json:"error"`
}

// ParseWindowsInstallResult parses the worker's result.json. Requested
// packages that matched no available update are reported as failed entries
// whose Title explains that, so a typo in a KB number is visible in the job
// result. A non-empty worker error is returned alongside the partial result.
func ParseWindowsInstallResult(b []byte) (InstallResult, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\ufeff"))
	var v winInstallResultJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return InstallResult{}, fmt.Errorf("windows install result: %w", err)
	}
	res := InstallResult{RebootRequired: v.RebootRequired}
	for _, u := range v.Installed {
		res.Installed = append(res.Installed, u.toModel())
	}
	for _, u := range v.Failed {
		res.Failed = append(res.Failed, u.toModel())
	}
	for _, name := range v.NotFound {
		res.Failed = append(res.Failed, model.Update{Name: name, Title: "not available on this server"})
	}
	if v.Error != "" {
		return res, fmt.Errorf("windows install: %s", v.Error)
	}
	return res, nil
}

// winPollJSON is install-poll.ps1 output.
type winPollJSON struct {
	Chunk   []byte `json:"chunk"` // base64 in JSON; encoding/json decodes it
	Offset  int64  `json:"offset"`
	Started bool   `json:"started"`
	Alive   bool   `json:"alive"`
	Done    bool   `json:"done"`
	Result  string `json:"result"`
}

func parseWinPoll(stdout []byte) (winPollJSON, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return winPollJSON{}, fmt.Errorf("windows install poll: no result in output")
	}
	var v winPollJSON
	if err := json.Unmarshal(payload, &v); err != nil {
		return winPollJSON{}, fmt.Errorf("windows install poll: %w", err)
	}
	return v, nil
}
