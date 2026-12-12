package discovery

import (
	"fmt"
	"strings"
)

// Markers around the real output, so login banners and MOTD are ignored
// (the same convention as the catalog package).
const (
	markerBegin = "===PW-BEGIN==="
	markerEnd   = "===PW-END==="
)

// Output protocol shared by both OSes. Structural lines start with "@@";
// everything read from a file (version evidence) is printed with a "| "
// prefix, so a hostile binary cannot forge a structural line by printing
// "@@F ..." from its --version output.
const (
	tagFile   = "@@F"       // start of one file's record: path (b64 on Windows)
	tagEnd    = "@@E"       // end of one file's record
	tagMethod = "@@M"       // version method evidence follows: kind, arg
	evPrefix  = "| "        // every evidence line
	tagTrunc  = "@@TRUNC"   // more files matched than max_files
	tagTime   = "@@TIMEOUT" // walk stopped at the time limit
)

// netFSTypes are file system types treated as "network": skipped unless
// the scan opts in.
const netFSTypes = "nfs|nfs4|cifs|smb3|smbfs|sshfs|fuse.sshfs|afs|ceph|glusterfs|fuse.glusterfs|9p|davfs|fuse.davfs2|lustre|gpfs|ncpfs|ocfs2|gfs2"

// heredoc embeds lines in a quoted here-document. Lines are paths or
// patterns; one that contained the terminator or a newline would end the
// document early, so they are rejected earlier (Options.Resolve, patterns).
func heredoc(delim string, lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return "<<'" + delim + "'\n" + b.String() + delim + "\n"
}

// findScriptLinux lists files whose base name matches names, below roots.
// Output: one path per line, then optional @@ lines.
func findScriptLinux(o Options, names []string) string {
	roots := o.RootsLinux
	if len(roots) == 0 {
		roots = []string{"/"}
	}
	net := "1"
	if o.IncludeNetwork {
		net = "0"
	}
	return fmt.Sprintf(`echo '%[1]s'
LIMIT=%[2]d; DEPTH=%[3]d; MAX=%[4]d; SKIPNET=%[5]s
START=$(date +%%s); TOTAL=0
TO=''; command -v timeout >/dev/null 2>&1 && TO=timeout
NICE=''; command -v nice >/dev/null 2>&1 && NICE='nice -n 19'
set --
while IFS= read -r p; do
  [ -n "$p" ] && set -- "$@" -path "$p" -prune -o
done %[6]s
if [ "$SKIPNET" = 1 ] && [ -r /proc/mounts ]; then
  NETM=$(awk '$3 ~ /^(%[7]s)$/ { print $2 }' /proc/mounts 2>/dev/null)
  if [ -n "$NETM" ]; then
    while IFS= read -r m; do
      m=$(printf '%%b' "$m")
      printf '@@SKIPMOUNT\t%%s\n' "$m"
      set -- "$@" -path "$m" -prune -o
    done <<PW_NETM
$NETM
PW_NETM
  fi
fi
FIRST=1
set -- "$@" -type f '('
while IFS= read -r n; do
  [ -n "$n" ] || continue
  if [ "$FIRST" = 1 ]; then FIRST=0; else set -- "$@" -o; fi
  set -- "$@" -name "$n"
done %[8]s
set -- "$@" ')' -print
while IFS= read -r root; do
  [ -n "$root" ] || continue
  if [ ! -d "$root" ]; then printf '@@MISSING\t%%s\n' "$root"; continue; fi
  LEFT=$(( LIMIT - ($(date +%%s) - START) ))
  if [ "$LEFT" -le 0 ]; then echo '%[9]s'; break; fi
  REM=$(( MAX - TOTAL ))
  if [ -n "$TO" ]; then
    RES=$($TO "$LEFT" $NICE find "$root" -maxdepth "$DEPTH" "$@" 2>/dev/null | head -n $((REM + 1)))
  else
    RES=$($NICE find "$root" -maxdepth "$DEPTH" "$@" 2>/dev/null | head -n $((REM + 1)))
  fi
  if [ -n "$RES" ]; then
    N=$(printf '%%s\n' "$RES" | wc -l)
    if [ "$N" -gt "$REM" ]; then
      printf '%%s\n' "$RES" | head -n "$REM"; echo '%[10]s'; break
    fi
    printf '%%s\n' "$RES"; TOTAL=$(( TOTAL + N ))
  fi
  if [ $(( $(date +%%s) - START )) -ge "$LIMIT" ]; then echo '%[9]s'; break; fi
done %[11]s
printf '@@ELAPSED\t%%s\n' $(( $(date +%%s) - START ))
echo '%[12]s'
`, markerBegin, o.TimeLimitSec, o.MaxDepth, o.MaxFiles, net,
		heredoc("PW_EXCL", o.ExcludesLinux), netFSTypes, heredoc("PW_NAMES", names),
		tagTime, tagTrunc, heredoc("PW_ROOTS", roots), markerEnd)
}

// probeScriptLinux inspects the given files. Input records, tab separated
// in a here-document: "F<TAB>path", then one "M<TAB>kind<TAB>arg" per
// method to collect evidence for.
func probeScriptLinux(o Options, files []probeFile) string {
	var in []string
	for _, f := range files {
		in = append(in, "F\t"+f.Path)
		for _, m := range f.Methods {
			in = append(in, "M\t"+m.Kind+"\t"+m.remoteArg())
		}
	}
	return fmt.Sprintf(`echo '%[1]s'
TAB=$(printf '\t'); RUN=%[2]s
TO=''; command -v timeout >/dev/null 2>&1 && TO=timeout
HASH=''
if command -v sha256sum >/dev/null 2>&1; then HASH='sha256sum'
elif command -v shasum >/dev/null 2>&1; then HASH='shasum -a 256'; fi
trusted() { [ -n "$(find "$1" -prune -user 0 ! -perm -020 ! -perm -002 -print 2>/dev/null)" ]; }
cur=''; real=''; size=0; TRUST=0
while IFS="$TAB" read -r tag a b; do
  case "$tag" in
  F)
    [ -n "$cur" ] && echo '%[3]s'
    cur="$a"
    printf '%[4]s\t%%s\n' "$cur"
    real=$(readlink -f -- "$cur" 2>/dev/null); [ -n "$real" ] || real="$cur"
    size=$(wc -c < "$real" 2>/dev/null | tr -d ' ')
    printf '@@real\t%%s\n@@size\t%%s\n@@mtime\t%%s\n' "$real" "$size" "$(stat -c %%Y -- "$real" 2>/dev/null)"
    if [ -n "$HASH" ] && [ "${size:-0}" -le 268435456 ]; then
      printf '@@sha256\t%%s\n' "$($HASH "$real" 2>/dev/null | cut -d' ' -f1)"
    fi
    own=none; oname=''
    if command -v dpkg >/dev/null 2>&1; then
      o=$(dpkg -S -- "$real" 2>/dev/null | head -n 1)
      [ -n "$o" ] || o=$(dpkg -S -- "$cur" 2>/dev/null | head -n 1)
      if [ -n "$o" ]; then own=dpkg; oname=${o%%%%: *}; fi
    fi
    if [ "$own" = none ] && command -v rpm >/dev/null 2>&1; then
      o=$(rpm -qf --qf '%%{NAME}\n' -- "$real" 2>/dev/null) && [ -n "$o" ] && { own=rpm; oname=$(printf '%%s\n' "$o" | head -n 1); }
    fi
    printf '@@own\t%%s\t%%s\n' "$own" "$oname"
    if trusted "$real"; then TRUST=1; else TRUST=0; fi
    printf '@@trust\t%%s\n' "$TRUST"
    ;;
  M)
    [ -n "$cur" ] || continue
    printf '%[5]s\t%%s\t%%s\n' "$a" "$b"
    case "$a" in
    release_file)
      d=$(dirname -- "$cur")
      printf '%%s\n' "$b" | tr '|' '\n' | while IFS= read -r rel; do
        if [ -f "$d/$rel" ]; then head -c 4096 "$d/$rel" 2>/dev/null | sed 's/^/%[6]s/'; break; fi
      done
      ;;
    command)
      if [ -z "$TO" ]; then echo '@@skip'"$TAB"'no timeout command on this host'
      elif [ "$RUN" = always ] || { [ "$RUN" = trusted ] && [ "$TRUST" = 1 ]; }; then
        ( cd / && LC_ALL=C $TO 10 "$cur" $b </dev/null 2>&1 | head -c 4096 | sed 's/^/%[6]s/' )
      else echo '@@skip'"$TAB"'file is not owned by root or is writable by others'; fi
      ;;
    jar_manifest)
      if command -v unzip >/dev/null 2>&1; then
        unzip -p "$cur" META-INF/MANIFEST.MF 2>/dev/null | tr -d '\r' | head -c 8192 | sed 's/^/%[6]s/'
      elif command -v bsdtar >/dev/null 2>&1; then
        bsdtar -xOf "$cur" META-INF/MANIFEST.MF 2>/dev/null | tr -d '\r' | head -c 8192 | sed 's/^/%[6]s/'
      else echo '@@skip'"$TAB"'no unzip on this host'; fi
      ;;
    binary_strings)
      if [ "${size:-0}" -le 268435456 ]; then
        grep -a -o -E -e "$b" "$cur" 2>/dev/null | head -n 5 | sed 's/^/%[6]s/'
      else echo '@@skip'"$TAB"'file is larger than 256 MB'; fi
      ;;
    esac
    ;;
  esac
done %[7]s
[ -n "$cur" ] && echo '%[3]s'
echo '%[8]s'
`, markerBegin, o.RunBinaries, tagEnd, tagFile, tagMethod, evPrefix,
		heredoc("PW_PROBE", in), markerEnd)
}
