package discovery

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Windows scripts are PowerShell 4.0 compatible (Server 2012 R2), pure
// ASCII and free of here-strings (internal/pslint checks all three in
// tests). Everything that came from an operator or from the file system
// (paths, patterns, arguments) travels base64 encoded (UTF-8): the script
// text then never needs quoting, and non-ASCII paths survive the console
// code page on the way back.

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// psItems renders items as a PowerShell expression "(D 'b64'), (D 'b64')"
// (decoded on the server), or @() for none. Wrap it in @( ) to get an array.
func psItems(items []string) string {
	if len(items) == 0 {
		return "@()"
	}
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = "(D '" + b64(s) + "')"
	}
	return strings.Join(parts, ", ")
}

const psPrelude = `$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$t = [char]9
function D([string]$s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
function E([string]$s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
`

// findScriptWindows walks the roots with an explicit stack: Get-ChildItem
// -Recurse has no depth limit before PowerShell 5, follows junctions and
// stops at the first long path. Reparse points (junctions, symlinks) are
// never followed, so a link cannot send the walk in circles or onto a
// network share.
func findScriptWindows(o Options, names []string) string {
	net := "$false"
	if o.IncludeNetwork {
		net = "$true"
	}
	return fmt.Sprintf(`Write-Output '%[1]s'
%[2]s$limit = %[3]d; $depth = %[4]d; $max = %[5]d; $net = %[6]s
$names = @(%[7]s)
$ex = @(%[8]s | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
$roots = @(%[9]s | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })
$sw = [Diagnostics.Stopwatch]::StartNew()
if ($roots.Count -eq 0) {
  $f = 'DriveType=3'
  if ($net) { $f = 'DriveType=3 OR DriveType=4' }
  $roots = @(Get-WmiObject -Class Win32_LogicalDisk -Filter $f | ForEach-Object { $_.DeviceID + '\' })
}
function Skip([string]$d) {
  foreach ($x in $ex) {
    if ($d.Equals($x, [StringComparison]::OrdinalIgnoreCase) -or $d.StartsWith($x + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
  }
  $leaf = [IO.Path]::GetFileName($d)
  if ($leaf -eq '$Recycle.Bin' -or $leaf -eq 'System Volume Information') { return $true }
  return $false
}
$stack = New-Object System.Collections.Stack
foreach ($r in $roots) {
  if (Test-Path -LiteralPath $r -PathType Container) { $stack.Push(@($r, 0)) } else { Write-Output ('@@MISSING' + $t + (E $r)) }
}
$found = 0; $stop = $false
while ($stack.Count -gt 0 -and -not $stop) {
  if ($sw.Elapsed.TotalSeconds -gt $limit) { Write-Output '%[10]s'; break }
  $item = $stack.Pop(); $dir = [string]$item[0]; $lvl = [int]$item[1]
  if (Skip $dir) { continue }
  $files = @()
  try { $files = [IO.Directory]::GetFiles($dir) } catch { $files = @() }
  foreach ($f in $files) {
    $leaf = [IO.Path]::GetFileName($f)
    foreach ($n in $names) {
      if ($leaf -like $n) {
        if ($found -ge $max) { Write-Output '%[11]s'; $stop = $true } else { Write-Output ('@@P' + $t + (E $f)); $found++ }
        break
      }
    }
    if ($stop) { break }
  }
  if ($stop -or $lvl -ge $depth) { continue }
  $subs = @()
  try { $subs = [IO.Directory]::GetDirectories($dir) } catch { $subs = @() }
  foreach ($s in $subs) {
    $a = 0
    try { $a = [int][IO.File]::GetAttributes($s) } catch { continue }
    if (($a -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
    $stack.Push(@($s, ($lvl + 1)))
  }
}
Write-Output ('@@ELAPSED' + $t + [int]$sw.Elapsed.TotalMilliseconds)
Write-Output '%[12]s'
`, markerBegin, psPrelude, o.TimeLimitSec, o.MaxDepth, o.MaxFiles, net,
		psItems(names), psItems(o.ExcludesWindows), psItems(o.RootsWindows),
		tagTime, tagTrunc, markerEnd)
}

// probeScriptWindows inspects files. Input: one string per file,
// "b64(path)|kind:b64(arg)|kind:b64(arg)".
func probeScriptWindows(o Options, files []probeFile) string {
	lines := make([]string, len(files))
	for i, f := range files {
		parts := []string{b64(f.Path)}
		for _, m := range f.Methods {
			parts = append(parts, m.Kind+":"+b64(m.remoteArg()))
		}
		lines[i] = "'" + strings.Join(parts, "|") + "'"
	}
	return fmt.Sprintf(`Write-Output '%[1]s'
%[2]s$run = '%[3]s'
$in = @(
%[4]s
)
$admins = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$inst = @()
foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
  Get-ItemProperty -Path $k | Where-Object { $_.DisplayName -and $_.InstallLocation } | ForEach-Object {
    $l = ([string]$_.InstallLocation).Trim().Trim([char]34).TrimEnd('\')
    if ($l.Length -gt 3) { $inst += New-Object PSObject -Property @{ n = [string]$_.DisplayName; l = $l } }
  }
}
$sysroot = ([string]$env:SystemRoot).TrimEnd('\')
function Emit([string]$text) {
  if ($text.Length -gt 8192) { $text = $text.Substring(0, 8192) }
  foreach ($l in ($text -split '\r?\n')) { Write-Output ('%[5]s' + $l) }
}
function RunCmd([string]$file, [string]$argline) {
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $file; $psi.Arguments = $argline
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  $pr = [Diagnostics.Process]::Start($psi)
  $so = $pr.StandardOutput.ReadToEndAsync(); $se = $pr.StandardError.ReadToEndAsync()
  if (-not $pr.WaitForExit(10000)) { try { $pr.Kill() } catch { } }
  return ([string]$so.Result + [Environment]::NewLine + [string]$se.Result)
}
$open = $false
foreach ($line in $in) {
  $parts = $line -split '\|'
  $p = D $parts[0]
  if ($open) { Write-Output '%[6]s' }
  $open = $true
  Write-Output ('%[7]s' + $t + $parts[0])
  $fi = Get-Item -LiteralPath $p -Force
  if (-not $fi) { Write-Output ('@@MISSING' + $t + $parts[0]); continue }
  Write-Output ('@@real' + $t + $parts[0])
  Write-Output ('@@size' + $t + $fi.Length)
  Write-Output ('@@mtime' + $t + [int64](($fi.LastWriteTimeUtc - (New-Object DateTime 1970, 1, 1)).TotalSeconds))
  if ($fi.Length -le 268435456) {
    $h = Get-FileHash -LiteralPath $p -Algorithm SHA256
    if ($h) { Write-Output ('@@sha256' + $t + $h.Hash.ToLower()) }
  }
  $own = 'none'; $oname = ''; $best = 0
  foreach ($i in $inst) {
    if ($p.StartsWith($i.l + '\', [StringComparison]::OrdinalIgnoreCase) -and $i.l.Length -gt $best) { $best = $i.l.Length; $own = 'installer'; $oname = $i.n }
  }
  if ($own -eq 'none' -and $p.StartsWith($sysroot + '\', [StringComparison]::OrdinalIgnoreCase)) { $own = 'os' }
  Write-Output ('@@own' + $t + $own + $t + (E $oname))
  $trust = '0'
  try {
    $sid = (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($admins -contains $sid) { $trust = '1' }
  } catch { }
  Write-Output ('@@trust' + $t + $trust)
  for ($i = 1; $i -lt $parts.Count; $i++) {
    $kind, $enc = $parts[$i] -split ':', 2
    $arg = D $enc
    Write-Output ('%[8]s' + $t + $kind + $t + $arg)
    try {
      if ($kind -eq 'file_version') {
        $vi = $fi.VersionInfo
        if ($arg -eq '' -or $arg -eq 'ProductVersion') { Write-Output ('%[5]s' + 'ProductVersion=' + $vi.ProductVersion) }
        if ($arg -eq '' -or $arg -eq 'FileVersion') { Write-Output ('%[5]s' + 'FileVersion=' + $vi.FileVersion) }
      } elseif ($kind -eq 'release_file') {
        $dir = [IO.Path]::GetDirectoryName($p)
        foreach ($rel in ($arg -split '\|')) {
          $f = [IO.Path]::GetFullPath([IO.Path]::Combine($dir, $rel.Replace('/', '\')))
          if (Test-Path -LiteralPath $f -PathType Leaf) { Emit ((Get-Content -LiteralPath $f -TotalCount 60) -join [Environment]::NewLine); break }
        }
      } elseif ($kind -eq 'command') {
        if ($run -eq 'always' -or ($run -eq 'trusted' -and $trust -eq '1')) { Emit (RunCmd $p $arg) }
        else { Write-Output ('@@skip' + $t + 'file is not owned by Administrators/SYSTEM') }
      } elseif ($kind -eq 'jar_manifest') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead($p)
        try {
          $e = $z.GetEntry('META-INF/MANIFEST.MF')
          if ($e) { $sr = New-Object IO.StreamReader($e.Open()); Emit ($sr.ReadToEnd().Replace([string][char]13, '')); $sr.Close() }
        } finally { $z.Dispose() }
      } elseif ($kind -eq 'binary_strings') {
        if ($fi.Length -le 67108864) {
          $s = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($p))
          $n = 0
          foreach ($m in [regex]::Matches($s, $arg)) { Write-Output ('%[5]s' + $m.Value); $n++; if ($n -ge 5) { break } }
        } else { Write-Output ('@@skip' + $t + 'file is larger than 64 MB') }
      }
    } catch { Write-Output ('@@skip' + $t + 'could not read evidence') }
  }
}
if ($open) { Write-Output '%[6]s' }
Write-Output '%[9]s'
`, markerBegin, psPrelude, o.RunBinaries, strings.Join(lines, ",\n"), evPrefix, tagEnd, tagFile, tagMethod, markerEnd)
}
