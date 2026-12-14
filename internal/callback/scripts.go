package callback

import (
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

type scriptParams struct {
	URL string // full report URL including the token
	ID  string // short id naming the unit/task/files
	Pin Pin
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psq(s string) string { return transport.QuotePowerShell(s) }

// linuxBody is what the one-shot service runs after the reboot. It waits for
// the package managers to finish and for systemd to settle, reports, then
// removes itself. It never fails the boot: every path ends with exit 0.
const linuxBody = `#!/bin/sh
# Patchwright one-time reboot callback. Removes itself after reporting.
URL=@URL@
PIN=@PIN@
UNIT=patchwright-callback-@ID@
cleanup() {
  systemctl disable "$UNIT.service" >/dev/null 2>&1
  rm -f "/etc/systemd/system/$UNIT.service" "/usr/local/lib/patchwright/$UNIT.sh"
  rmdir /usr/local/lib/patchwright 2>/dev/null
  systemctl daemon-reload >/dev/null 2>&1
}
start=$(date +%s)
# Wait (up to 60 minutes) until package managers are idle and boot has settled.
while [ $(( $(date +%s) - start )) -lt 3600 ]; do
  up=$(cut -d. -f1 /proc/uptime)
  busy=0
  pgrep -x 'apt|apt-get|dpkg|dnf|yum|zypper|rpm' >/dev/null 2>&1 && busy=1
  # Not -x unattended-upgr: Ubuntu's unattended-upgrade-shutdown has that
  # process name too and runs all the time.
  pgrep -f 'bin/unattended-upgrade( |$)' >/dev/null 2>&1 && busy=1
  state=$(systemctl is-system-running 2>/dev/null)
  case "$state" in starting|initializing|stopping) busy=1;; esac
  [ "$up" -ge 60 ] && [ "$busy" = 0 ] && break
  sleep 10
done
boot=$(date -u -d "@$(( $(date +%s) - $(cut -d. -f1 /proc/uptime) ))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
needed=null
[ -e /var/run/reboot-required ] && needed=true
if [ "$needed" = null ] && command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 && needed=false || needed=true
fi
[ "$needed" = null ] && [ -d /var/lib/dpkg ] && needed=false
body="{\"boot_time\":\"$boot\",\"reboot_needed\":$needed}"
n=0
while [ $n -lt 60 ]; do
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$PIN" ]; then
      curl -fsS -k --pinnedpubkey "$PIN" -m 20 -H 'Content-Type: application/json' -d "$body" "$URL" >/dev/null 2>&1 && break
    else
      curl -fsS -m 20 -H 'Content-Type: application/json' -d "$body" "$URL" >/dev/null 2>&1 && break
    fi
  fi
  n=$((n+1)); sleep 15
done
cleanup
exit 0
`

func linuxInstall(p scriptParams) string {
	pin := ""
	if p.Pin.SPKI != "" {
		pin = p.Pin.SPKI
	}
	body := strings.NewReplacer("@URL@", shq(p.URL), "@PIN@", shq(pin), "@ID@", p.ID).Replace(linuxBody)
	return `command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || { echo "no systemd" >&2; exit 3; }
umask 077
mkdir -p /usr/local/lib/patchwright || exit 1
cat > /usr/local/lib/patchwright/patchwright-callback-` + p.ID + `.sh <<'PATCHWRIGHT_CB_EOF'
` + body + `PATCHWRIGHT_CB_EOF
chmod 0700 /usr/local/lib/patchwright/patchwright-callback-` + p.ID + `.sh
cat > /etc/systemd/system/patchwright-callback-` + p.ID + `.service <<'PATCHWRIGHT_CB_EOF'
[Unit]
Description=Patchwright one-time reboot callback
After=network-online.target
Wants=network-online.target

[Service]
# simple, not oneshot: a oneshot unit holds up the end of the boot, and the
# script waits for systemctl is-system-running to leave "starting".
Type=simple
ExecStart=/usr/local/lib/patchwright/patchwright-callback-` + p.ID + `.sh
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
PATCHWRIGHT_CB_EOF
systemctl daemon-reload && systemctl enable patchwright-callback-` + p.ID + `.service >/dev/null 2>&1
`
}

func linuxCheck(p scriptParams) string {
	return `if [ -e /etc/systemd/system/patchwright-callback-` + p.ID + `.service ] || [ -e /usr/local/lib/patchwright/patchwright-callback-` + p.ID + `.sh ]; then echo present; else echo absent; fi`
}

func linuxRemove(p scriptParams) string {
	return `systemctl disable patchwright-callback-` + p.ID + `.service >/dev/null 2>&1
rm -f /etc/systemd/system/patchwright-callback-` + p.ID + `.service /usr/local/lib/patchwright/patchwright-callback-` + p.ID + `.sh
rmdir /usr/local/lib/patchwright 2>/dev/null
systemctl daemon-reload >/dev/null 2>&1
exit 0`
}

// windowsBody is what the scheduled task runs after the reboot. It is plain
// ASCII and PowerShell 3 compatible, so it runs on Windows Server 2012 R2.
const windowsBody = `$ErrorActionPreference = 'SilentlyContinue'
$url = @URL@
$pin = @PIN@
$task = 'PatchwrightCallback-@ID@'
$self = $MyInvocation.MyCommand.Path
function Remove-Me {
    schtasks.exe /Delete /TN $task /F | Out-Null
    Remove-Item -LiteralPath $self -Force
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($pin) {
    [Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($s, $cert, $chain, $errs)
        return ($cert -ne $null -and ((New-Object Security.Cryptography.SHA256Managed).ComputeHash($cert.GetRawCertData()) | ForEach-Object { $_.ToString('X2') }) -join '' -ieq $pin)
    }
}
$start = Get-Date
while (((Get-Date) - $start).TotalMinutes -lt 60) {
    $os = Get-WmiObject Win32_OperatingSystem
    $boot = $os.ConvertToDateTime($os.LastBootUpTime)
    $up = ((Get-Date) - $boot).TotalSeconds
    $busy = Get-Process -Name TiWorker, TrustedInstaller, msiexec, wusa, WUSA, setup -ErrorAction SilentlyContinue | Where-Object { $_.CPU -gt 0 -and $_.Name -ne 'TrustedInstaller' }
    $svc = Get-WmiObject Win32_Service -Filter "Name='TrustedInstaller'"
    if ($up -ge 180 -and -not $busy) { break }
    Start-Sleep -Seconds 15
}
$os = Get-WmiObject Win32_OperatingSystem
$bootUtc = $os.ConvertToDateTime($os.LastBootUpTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$needed = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $needed = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $needed = $true }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations).PendingFileRenameOperations) { $needed = $true }
$body = '{"boot_time":"' + $bootUtc + '","reboot_needed":' + $needed.ToString().ToLower() + '}'
for ($i = 0; $i -lt 60; $i++) {
    try {
        Invoke-WebRequest -Uri $url -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 20 -UseBasicParsing | Out-Null
        break
    } catch { Start-Sleep -Seconds 15 }
}
Remove-Me
`

func windowsDir() string { return `$env:ProgramData + '\Patchwright'` }

func windowsInstall(p scriptParams) string {
	body := strings.NewReplacer("@URL@", psq(p.URL), "@PIN@", psq(p.Pin.CertSHA256), "@ID@", p.ID).Replace(windowsBody)
	return `$ErrorActionPreference = 'Stop'
$dir = ` + windowsDir() + `
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$f = Join-Path $dir 'callback-` + p.ID + `.ps1'
Set-Content -LiteralPath $f -Encoding ASCII -Value @'
` + body + `'@
icacls.exe $f /inheritance:r /grant 'SYSTEM:F' 'Administrators:F' | Out-Null
$tr = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $f + '"'
schtasks.exe /Create /TN 'PatchwrightCallback-` + p.ID + `' /SC ONSTART /RU SYSTEM /RL HIGHEST /TR $tr /F | Out-Null
if ($LASTEXITCODE -ne 0) { throw "schtasks create failed ($LASTEXITCODE)" }
`
}

func windowsCheck(p scriptParams) string {
	return `$f = Join-Path (` + windowsDir() + `) 'callback-` + p.ID + `.ps1'
schtasks.exe /Query /TN 'PatchwrightCallback-` + p.ID + `' 2>&1 | Out-Null
if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $f)) { 'present' } else { 'absent' }`
}

func windowsRemove(p scriptParams) string {
	return `schtasks.exe /Delete /TN 'PatchwrightCallback-` + p.ID + `' /F 2>&1 | Out-Null
Remove-Item -LiteralPath (Join-Path (` + windowsDir() + `) 'callback-` + p.ID + `.ps1') -Force -ErrorAction SilentlyContinue
exit 0`
}
