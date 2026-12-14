package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/wilminator/patchwright/internal/bundle"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// diagnoseTimeout bounds one capture: a server that just failed may be
// slow, rebooting or gone, and the job must not wait on it for long.
const diagnoseTimeout = 90 * time.Second

const linuxEventsScript = `
echo "### journal: warnings and errors, last 3 hours"
journalctl -p warning --since "-3 hours" --no-pager 2>&1 | tail -n 300
for f in /var/log/dpkg.log /var/log/apt/term.log /var/log/dnf.log /var/log/dnf.rpm.log /var/log/yum.log /var/log/zypp/history; do
  if [ -r "$f" ]; then echo; echo "### tail of $f"; tail -n 120 "$f"; fi
done
echo; echo "### uptime / disk"; uptime 2>&1; df -h / /var /tmp 2>&1
`

const windowsEventsScript = `
$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddHours(-3)
foreach ($log in 'System','Application','Setup','Microsoft-Windows-WindowsUpdateClient/Operational') {
  "### event log $log: critical, error and warning, last 3 hours"
  try {
    Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$since; Level=1,2,3} -MaxEvents 80 -ErrorAction Stop |
      ForEach-Object { '{0:o} [{1}] {2} (id {3}): {4}' -f $_.TimeCreated, $_.LevelDisplayName, $_.ProviderName, $_.Id, (($_.Message -split "` + "`r?`n" + `")[0]) }
  } catch { "(none or unreadable: $($_.Exception.Message))" }
}
"### pending reboot / uptime"
$b = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
"last boot: $($b.ToString('o'))"
`

// Diagnose captures server-side facts for a failed job and stores them. It
// is best effort: every problem is recorded in the capture itself, never
// returned as a failure of the job. Called when a job ends failed or
// incomplete, and again by the API when an operator asks for a refresh.
func (r *Runner) Diagnose(ctx context.Context, jobID int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), diagnoseTimeout)
	defer cancel()
	job, err := r.cfg.Store.GetJob(ctx, jobID)
	if err != nil {
		return err
	}
	d := bundle.Diagnostics{CollectedAt: time.Now().UTC()}
	r.captureEvents(ctx, job, &d)
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return r.cfg.Store.SaveJobDiagnostics(ctx, jobID, b)
}

func (r *Runner) captureEvents(ctx context.Context, job model.Job, d *bundle.Diagnostics) {
	srv, err := r.cfg.Store.GetServer(ctx, job.ServerID)
	if err != nil {
		d.Error = fmt.Sprintf("load server: %v", err)
		return
	}
	d.OSFamily, d.OSID, d.OSVersion, d.OSName = srv.OSFamily, srv.OSID, srv.OSVersion, srv.OSName
	env := &Env{Store: r.cfg.Store, Output: io.Discard, runner: r, job: job}
	t, err := env.Connect(ctx, srv)
	if err != nil {
		d.Error = fmt.Sprintf("server not reachable for log capture: %v", err)
		return
	}
	defer t.Close()
	d.Transport = string(t.Kind())

	family := srv.OSFamily
	if t.Kind().WindowsOnly() {
		family = "windows"
	} else if r.cfg.Detect != nil {
		if info, err := r.cfg.Detect(ctx, t); err == nil {
			d.OSFamily, d.OSID, d.OSVersion, d.OSName = info.Family, info.ID, info.Version, info.Name
			family = info.Family
		} else {
			d.Error = fmt.Sprintf("detect OS: %v", err)
		}
	}
	cmd := transport.Command{Shell: transport.POSIX, Script: linuxEventsScript, Sudo: true, Timeout: 60 * time.Second}
	if family == "windows" {
		cmd = transport.Command{Shell: transport.PowerShell, Script: windowsEventsScript, Timeout: 60 * time.Second}
	}
	res, err := t.Run(ctx, cmd)
	if err != nil {
		if d.Error != "" {
			d.Error += "; "
		}
		d.Error += fmt.Sprintf("read event logs: %v", err)
		return
	}
	d.Events = string(res.Stdout)
	if len(res.Stderr) > 0 {
		d.Events += "\n### stderr\n" + string(res.Stderr)
	}
}
