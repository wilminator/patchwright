package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/version"
)

// FormatVersion is bumped when the layout of the zip changes.
const FormatVersion = 1

// Diagnostics is what is captured from the server when a job fails. It is
// stored as JSON in job_diagnostics.
type Diagnostics struct {
	CollectedAt time.Time `json:"collected_at"`
	Transport   string    `json:"transport,omitempty"`
	OSFamily    string    `json:"os_family,omitempty"`
	OSID        string    `json:"os_id,omitempty"`
	OSVersion   string    `json:"os_version,omitempty"`
	OSName      string    `json:"os_name,omitempty"`
	// Events is recent warning/error output of the server's event log
	// (journal on Linux, event logs on Windows) and package-manager logs.
	Events string `json:"events,omitempty"`
	// Error says why part of the capture is missing (server unreachable...).
	Error string `json:"error,omitempty"`
}

// Input is everything Build needs.
type Input struct {
	Job         model.Job
	Server      model.Server // zero when the server was deleted
	Diagnostics *Diagnostics // nil when none was captured
	Now         time.Time
}

// Manifest is manifest.json, the first thing a tool should read.
type Manifest struct {
	FormatVersion int       `json:"format_version"`
	CreatedAt     time.Time `json:"created_at"`
	Patchwright   string    `json:"patchwright_version"`
	JobID         int64     `json:"job_id"`
	JobKind       string    `json:"job_kind"`
	JobStatus     string    `json:"job_status"`
	ServerID      int64     `json:"server_id"`
	ServerName    string    `json:"server_name"`
	Error         string    `json:"error"`
	Files         []string  `json:"files"`
	Redacted      bool      `json:"redacted"`
	Notes         []string  `json:"notes,omitempty"`
}

// Build returns the zip. Layout:
//
//	manifest.json  index, job id/kind/status, error summary
//	job.json       the job row (params, result, timestamps), no output
//	output.log     the job log
//	server.json    name, address, OS, transports (no credentials)
//	environment.json  Patchwright version, build platform, transport used
//	events.txt     recent server event log / journal / package logs
//
// Every text file passes through Redact.
func Build(in Input) ([]byte, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	j := in.Job
	output := Redact(j.Output)
	j.Output = ""
	j.Error = Redact(j.Error)
	jobJSON, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return nil, err
	}
	srv := map[string]any{"id": j.ServerID, "deleted": in.Server.ID == 0}
	if in.Server.ID != 0 {
		s := in.Server
		srv = map[string]any{
			"id": s.ID, "name": s.Name, "address": s.Address, "port": s.Port,
			"transports": s.Transports, "os_family": s.OSFamily, "os_id": s.OSID,
			"os_version": s.OSVersion, "os_name": s.OSName, "driver": s.Driver,
			"timezone": s.Timezone, "tags": s.Tags, "group_ids": s.GroupIDs,
			"winrm_https": s.WinRMHTTPS,
		}
	}
	env := map[string]any{
		"patchwright_version": version.Version, "server_build": runtime.GOOS + "/" + runtime.GOARCH,
	}
	var notes []string
	events := ""
	if d := in.Diagnostics; d != nil {
		env["transport"] = d.Transport
		env["diagnostics_collected_at"] = d.CollectedAt
		if d.OSName != "" { // what the failure-time probe saw beats the last scan
			srv["os_family"], srv["os_id"], srv["os_version"], srv["os_name"] = d.OSFamily, d.OSID, d.OSVersion, d.OSName
		}
		events = Redact(d.Events)
		if d.Error != "" {
			notes = append(notes, "server diagnostics incomplete: "+Redact(d.Error))
		}
	} else {
		notes = append(notes, "no server diagnostics were captured for this job")
	}
	srvJSON, _ := json.MarshalIndent(srv, "", "  ")
	envJSON, _ := json.MarshalIndent(env, "", "  ")

	files := []struct {
		name string
		data []byte
	}{
		{"job.json", jobJSON},
		{"output.log", []byte(output)},
		{"server.json", srvJSON},
		{"environment.json", envJSON},
	}
	if events != "" {
		files = append(files, struct {
			name string
			data []byte
		}{"events.txt", []byte(events)})
	}
	m := Manifest{
		FormatVersion: FormatVersion, CreatedAt: now, Patchwright: version.Version,
		JobID: j.ID, JobKind: string(j.Kind), JobStatus: string(j.Status),
		ServerID: j.ServerID, ServerName: fmt.Sprint(srv["name"]), Error: j.Error,
		Redacted: true, Notes: notes,
	}
	if in.Server.ID == 0 {
		m.ServerName = ""
	}
	m.Files = []string{"manifest.json"}
	for _, f := range files {
		m.Files = append(m.Files, f.name)
	}
	mj, _ := json.MarshalIndent(m, "", "  ")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range append([]struct {
		name string
		data []byte
	}{{"manifest.json", mj}}, files...) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
