package osdriver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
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
	// ProductType is Win32_OperatingSystem.ProductType: 1 workstation,
	// 2 domain controller, 3 server. 0 means the script was too old to send it.
	ProductType      int    `json:"productType"`
	EditionID        string `json:"editionID"`        // "Professional", "EnterpriseS", "ServerDatacenter"
	DisplayVersion   string `json:"displayVersion"`   // "24H2"; Windows 10 20H2 and later
	ReleaseID        string `json:"releaseId"`        // "1809"; older Windows 10 / Server
	InstallationType string `json:"installationType"` // "Client", "Server", "Server Core"
}

// Windows ProductType values (Win32_OperatingSystem).
const (
	winWorkstation      = 1
	winDomainController = 2
	winServer           = 3
)

// winServerBuilds names server releases by build number. Server and client
// share build numbers (14393 is both Server 2016 and Windows 10 1607;
// 26100 is both Server 2025 and Windows 11 24H2), which is why ProductType
// has to be checked before looking a build up.
var winServerBuilds = map[int]string{
	9200:  "Windows Server 2012",
	9600:  "Windows Server 2012 R2",
	14393: "Windows Server 2016",
	17763: "Windows Server 2019",
	18363: "Windows Server, version 1909", // Semi-Annual Channel, long EOL
	19042: "Windows Server, version 20H2", // Semi-Annual Channel, long EOL
	20348: "Windows Server 2022",
	25398: "Windows Server, version 23H2", // Annual Channel (containers / AKS)
	26100: "Windows Server 2025",
}

// winClientBuilds names client releases: product and feature update.
// LTSC editions share these builds (LTSC 2019 = 17763, LTSC 2021 = 19044,
// LTSC 2024 = 26100); the caption says "LTSC", so no separate entries.
var winClientBuilds = map[int][2]string{
	9600:  {"Windows 8.1", ""},
	10240: {"Windows 10", "1507"},
	14393: {"Windows 10", "1607"},
	17763: {"Windows 10", "1809"},
	19041: {"Windows 10", "2004"},
	19042: {"Windows 10", "20H2"},
	19043: {"Windows 10", "21H1"},
	19044: {"Windows 10", "21H2"},
	19045: {"Windows 10", "22H2"},
	22000: {"Windows 11", "21H2"},
	22621: {"Windows 11", "22H2"},
	22631: {"Windows 11", "23H2"},
	26100: {"Windows 11", "24H2"},
	26200: {"Windows 11", "25H2"},
	28000: {"Windows 11", "26H1"}, // only preinstalled on new Arm devices
}

// winEditionNames turns registry EditionIDs into the words Microsoft uses
// in product names. Only needed when the WMI caption cannot be used.
var winEditionNames = map[string]string{
	"Core":                    "Home",
	"CoreSingleLanguage":      "Home Single Language",
	"Professional":            "Pro",
	"ProfessionalWorkstation": "Pro for Workstations",
	"Education":               "Education",
	"Enterprise":              "Enterprise",
	"EnterpriseS":             "Enterprise LTSC",
	"IoTEnterprise":           "IoT Enterprise",
	"IoTEnterpriseS":          "IoT Enterprise LTSC",
	"ServerStandard":          "Standard",
	"ServerDatacenter":        "Datacenter",
	"ServerTurbine":           "Datacenter: Azure Edition",
}

// ParseWindowsOS parses detect.ps1 output (Win32_OperatingSystem plus a
// few registry values) into an OSInfo.
//
// Version stays the kernel version, e.g. "10.0.26100" (Server 2012 R2
// reports "6.3.9600"), because that is stable and comparable. Everything a
// human wants goes into Name, built as
//
//	<product> <edition> [<feature update>] (<role>)
//	"Windows 11 Pro 24H2 (client)"
//	"Windows Server 2022 Datacenter (server)"
//	"Windows Server 2019 Standard (server, domain controller)"
//
// The product comes from the build number, not the caption, because the
// caption is translated on non-English installs and Windows 11 and 10 share
// kernel version 10.0. The role comes from ProductType; output from an
// older detect script without it falls back to looking for "Server" in
// the caption.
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
		Name:    winFriendlyName(v),
	}, nil
}

// winFriendlyName builds OSInfo.Name; see ParseWindowsOS.
func winFriendlyName(v winOSJSON) string {
	caption := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v.Caption), "Microsoft "))
	build, _ := strconv.Atoi(v.BuildNumber)
	if build == 0 {
		// "10.0.20348" -> 20348
		if i := strings.LastIndexByte(v.Version, '.'); i >= 0 {
			build, _ = strconv.Atoi(v.Version[i+1:])
		}
	}

	server := v.ProductType == winServer || v.ProductType == winDomainController
	if v.ProductType == 0 {
		server = strings.Contains(caption, "Server")
	}
	role := "client"
	if server {
		role = "server"
		if v.ProductType == winDomainController {
			role += ", domain controller"
		}
		if v.InstallationType == "Server Core" {
			role += ", Server Core"
		}
	}

	var product, feature string
	if server {
		product = winServerBuilds[build]
	} else {
		c := winClientBuilds[build]
		product, feature = c[0], c[1]
		if product == "" && build >= 22000 {
			product = "Windows 11" // a build newer than our table
		}
	}
	if !server {
		// The registry knows the feature update even when our table
		// does not (or when a Windows 10 LTSC build is reused).
		if v.DisplayVersion != "" {
			feature = v.DisplayVersion
		} else if v.ReleaseID != "" {
			feature = v.ReleaseID
		}
	}

	var parts []string
	switch {
	case product == "":
		// Unknown build: the caption is the best we have.
		parts = append(parts, caption)
	case strings.HasPrefix(caption, product+" "):
		// "Windows 11 Pro": keep the caption's edition wording, which also
		// carries "LTSC 2021" and similar.
		parts = append(parts, caption)
	default:
		parts = append(parts, product)
		if ed := winEditionNames[v.EditionID]; ed != "" {
			parts = append(parts, ed)
		} else if v.EditionID != "" {
			parts = append(parts, v.EditionID)
		}
	}
	if feature != "" {
		parts = append(parts, feature)
	}
	name := strings.Join(parts, " ")
	if name == "" {
		name = "Windows " + v.Version
	}
	return name + " (" + role + ")"
}

// --- Inventory ---

// WindowsUpdateSource is where the Windows Update Agent on the device is
// configured to get updates from. Patchwright never changes this
// configuration (docs/decisions.md #2). It reports it so an admin can see
// why two servers offer different updates, and a per-server or per-group
// setting (model.UpdateSource) can bypass WSUS for Patchwright's own
// searches and installs.
type WindowsUpdateSource struct {
	// WSUSServer is the WUServer policy value, e.g. "http://wsus01:8530".
	WSUSServer string `json:"wsus_server"`
	// StatusServer is WUStatusServer, where clients report status.
	StatusServer string `json:"wsus_status_server"`
	// UseWSUS is the AU\UseWUServer policy. A WUServer value with
	// UseWUServer=0 is ignored by Windows, so both are needed.
	UseWSUS bool `json:"use_wsus"`
	// NoInternet is the "Do not connect to any Windows Update Internet
	// locations" policy. With it, bypassing WSUS fails on the device.
	NoInternet bool `json:"no_internet"`
	// DefaultService is the name of the service Automatic Updates uses,
	// e.g. "Windows Server Update Service", "Microsoft Update" or
	// "Windows Update". Empty when the agent could not be asked.
	DefaultService string `json:"default_service"`
	// MicrosoftUpdateRegistered reports whether the Microsoft Update
	// service is registered (needed for the microsoft_update source;
	// Patchwright registers it on first use).
	MicrosoftUpdateRegistered bool `json:"microsoft_update_registered"`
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
		WUServer        string `json:"wuServer"`
		StatusServer    string `json:"statusServer"`
		UseWUServer     bool   `json:"useWUServer"`
		NoInternet      bool   `json:"noInternet"`
		DefaultService  string `json:"defaultService"`
		MicrosoftUpdate bool   `json:"microsoftUpdate"`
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

			NoInternet:                v.WSUS.NoInternet,
			DefaultService:            v.WSUS.DefaultService,
			MicrosoftUpdateRegistered: v.WSUS.MicrosoftUpdate,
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

// ErrMicrosoftUpdateNotRegistered is returned by ParseWindowsUpdates when
// the microsoft_update source was asked for but the Microsoft Update
// service is not registered on the server yet. The driver then registers
// it as SYSTEM and searches again.
var ErrMicrosoftUpdateNotRegistered = errors.New("windows updates: the Microsoft Update service is not registered on this server")

// Causes reported in WindowsUpdateError.Cause.
const (
	// WUServiceUnavailable: the Windows Update service itself is not working
	// (disabled, missing or unable to start). Fix it on the server.
	WUServiceUnavailable = "service-unavailable"
	// WUSearchFailed: the service works but could not get the list of updates
	// from its source (WSUS or Microsoft unreachable, proxy, certificate).
	WUSearchFailed = "search-failed"
)

// WindowsUpdateError is a failure to list a Windows server's updates.
type WindowsUpdateError struct {
	Cause   string // one of the WU* constants
	HResult string // e.g. "0x80072EE2", when Windows gave one
	Detail  string
	// Disabled: the service's start type is Disabled.
	Disabled bool
}

// NotReady reports whether waiting can help: the service is not working, and
// it has not been disabled, which only an admin can undo.
func (e *WindowsUpdateError) NotReady() bool {
	return e.Cause == WUServiceUnavailable && !e.Disabled
}

func (e *WindowsUpdateError) Error() string {
	what := "Windows Update could not retrieve updates"
	if e.Cause == WUServiceUnavailable {
		what = "the Windows Update service is not working on this server"
	}
	code := ""
	if e.HResult != "" {
		code = " " + e.HResult
	}
	return fmt.Sprintf("%s (%s%s): %s", what, e.Cause, code, e.Detail)
}

// winServiceHResults mean the service could not be used at all.
var winServiceHResults = map[string]bool{
	"0X80070422": true, // the service is disabled
	"0X80070424": true, // the service does not exist
	"0X8007045B": true, // a system shutdown is in progress
	"0X80080005": true, // the service would not start
	"0X8024001E": true, // the service is being stopped
}

func winUpdateFailure(hresult, startMode, msg string) *WindowsUpdateError {
	e := &WindowsUpdateError{Cause: WUSearchFailed, HResult: hresult, Detail: strings.TrimSpace(msg)}
	if winServiceHResults[strings.ToUpper(hresult)] || strings.EqualFold(startMode, "Disabled") {
		e.Cause = WUServiceUnavailable
	}
	e.Disabled = strings.EqualFold(startMode, "Disabled") || strings.EqualFold(hresult, "0x80070422")
	if startMode != "" {
		e.Detail += fmt.Sprintf(" [wuauserv start type: %s]", startMode)
	}
	return e
}

// ParseWindowsUpdates parses updates.ps1 output (a WUA search).
func ParseWindowsUpdates(stdout []byte) ([]model.Update, error) {
	payload, ok := winExtractJSON(stdout)
	if !ok {
		return nil, fmt.Errorf("windows updates: no result in output")
	}
	var v struct {
		ResultCode           int                    `json:"resultCode"`
		Updates              winList[winUpdateJSON] `json:"updates"`
		NeedsMicrosoftUpdate bool                   `json:"needsMicrosoftUpdate"`
	}
	if err := json.Unmarshal(payload, &v); err != nil {
		return nil, fmt.Errorf("windows updates: %w", err)
	}
	if v.NeedsMicrosoftUpdate {
		return nil, ErrMicrosoftUpdateNotRegistered
	}
	// OperationResultCode: 2 succeeded, 3 succeeded with errors; 4 failed,
	// 5 aborted. A failed search must not look like "fully patched".
	if v.ResultCode == 4 || v.ResultCode == 5 {
		return nil, &WindowsUpdateError{Cause: WUSearchFailed, Detail: fmt.Sprintf("the search ended with result code %d", v.ResultCode)}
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
		CBS     bool `json:"cbsRebootPending"`
		WU      bool `json:"wuRebootRequired"`
		Renames int  `json:"pendingFileRenames"`
		SysInfo bool `json:"systemInfoRebootRequired"`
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

// NotOffered is the Title of a failed entry for a requested update that
// Windows Update did not offer, for example because it is already installed.
const NotOffered = "not available on this server"

// ParseWindowsInstallResult parses the worker's result.json. Requested
// packages that matched no available update are reported as failed entries
// whose Title explains that, so a typo in a KB number is visible in the job
// result. A non-empty worker error is returned alongside the partial result,
// and so is an error when updates failed and none was installed.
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
		res.Failed = append(res.Failed, model.Update{Name: name, Title: NotOffered})
	}
	if v.Error != "" {
		return res, fmt.Errorf("windows install: %s", v.Error)
	}
	if len(v.Failed) > 0 && len(v.Installed) == 0 {
		return res, fmt.Errorf("windows install: no update was installed, %d failed; first: %s: %s",
			len(v.Failed), v.Failed[0].Title, v.Failed[0].Error)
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

// WindowsLockResult is what the lock worker reports: the KB numbers whose
// hidden state it changed.
type WindowsLockResult struct {
	Changed []string `json:"changed"`
	Error   string   `json:"error"`
}

// ParseWindowsLockResult parses lock-worker result.json.
func ParseWindowsLockResult(b []byte) (WindowsLockResult, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte{0xEF, 0xBB, 0xBF})
	var v WindowsLockResult
	if err := json.Unmarshal(b, &v); err != nil {
		return v, fmt.Errorf("windows lock result: %w", err)
	}
	if v.Error != "" {
		return v, fmt.Errorf("windows lock: %s", v.Error)
	}
	return v, nil
}
