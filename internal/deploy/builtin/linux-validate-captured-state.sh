#!/bin/sh
# Patchwright built-in: Linux - validate against captured state
# After a reboot: every service that was active in the baseline is active
# again, every port that was listening is listening again, and no unit
# failed that was not already failed. Services and ports get WAIT seconds
# to come back. A task that runs only when needed (a one-shot unit whose
# start condition is not met this time, such as a check only a first boot
# needs) is not missing. Without a baseline (nothing captured) it only checks that
# systemd finished booting and lists the failed units.
#
# Settings: set them in the plan, group or server (the form is built from the @param lines below).
# @param WAIT number "Seconds to wait for everything to come back" default="300"
# @param IGNORE_PORTS ports "Extra ports to ignore"
# @param IGNORE_EPHEMERAL_FROM number "Listening ports at or above this are not compared" default="32768"
WAIT=300                       # seconds to wait for everything to come back
IGNORE_UNITS='^(user@|user-runtime-dir@|session-|getty@|serial-getty@|apt-daily|dnf-makecache|fwupd-refresh|motd-news|packagekit|systemd-tmpfiles-clean|cloud-)'
IGNORE_PORTS=''                # extra ports to ignore, space separated, e.g. "68 323"
IGNORE_EPHEMERAL_FROM=32768    # listening ports at or above this are not compared

command -v systemctl >/dev/null 2>&1 || { echo "systemctl not found" >&2; exit 1; }

STATE_DIR=/var/lib/patchwright
FALLBACK_DIR=/var/tmp/patchwright-$(id -u)
for d in "$STATE_DIR" "$FALLBACK_DIR"; do
  [ -d "$d/baseline" ] && BASE=$d/baseline && break
done

listening() {
  if command -v ss >/dev/null 2>&1; then
    ss -H -tuln 2>/dev/null | awk '{n=split($5,a,":"); print $1, a[n]}'
  else
    netstat -tuln 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ {n=split($4,a,":"); p=$1; sub(/6$/,"",p); print p, a[n]}'
  fi | sort -u
}

# Reads units; drops one-shot units systemd looked at in this boot and
# skipped because their start condition was not met. A disabled unit was
# never looked at (timestamp 0), so it stays.
drop_skipped() {
  while read -r u; do
    [ -n "$u" ] || continue
    p=$(systemctl show -p Type -p ConditionResult -p ConditionTimestampMonotonic "$u" 2>/dev/null)
    case "$p" in *Type=oneshot*)
      case "$p" in *ConditionResult=no*)
        case "$p" in *ConditionTimestampMonotonic=[1-9]*) continue;; esac;;
      esac;;
    esac
    echo "$u"
  done
}

keep_ports() {
  awk -v lim="$IGNORE_EPHEMERAL_FROM" -v ign="$IGNORE_PORTS" 'BEGIN{n=split(ign,a," "); for(i=1;i<=n;i++) skip[a[i]]=1} ($2+0)<lim && !($2 in skip)'
}

if [ -z "$BASE" ]; then
  echo "NOTE: no captured baseline on this host; checking only that the system finished booting."
  i=0
  while :; do
    s=$(systemctl is-system-running 2>/dev/null)
    case "$s" in running|degraded) break;; esac
    [ "$i" -ge "$WAIT" ] && { echo "FAIL: systemd state is '$s' after ${WAIT}s"; exit 1; }
    sleep 5; i=$((i+5))
  done
  echo "systemd state: $s"
  systemctl list-units --type=service --state=failed --no-legend --plain 2>/dev/null | awk '{print "failed unit: " $1}'
  exit 0
fi

echo "comparing with baseline captured $(cat "$BASE/captured_at" 2>/dev/null)"
if [ "$(cat "$BASE/boot_id" 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ]; then
  echo "NOTE: the host has not rebooted since the baseline was captured"
fi

i=0
while :; do
  systemctl list-units --type=service --state=active --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u > /tmp/.pw-now-svc.$$
  listening | keep_ports | sort -u > /tmp/.pw-now-ports.$$
  grep -Ev "$IGNORE_UNITS" "$BASE/services" | sort -u > /tmp/.pw-base-svc.$$
  keep_ports < "$BASE/ports" | sort -u > /tmp/.pw-base-ports.$$
  MISSING_SVC=$(comm -23 /tmp/.pw-base-svc.$$ /tmp/.pw-now-svc.$$ | drop_skipped)
  MISSING_PORTS=$(comm -23 /tmp/.pw-base-ports.$$ /tmp/.pw-now-ports.$$)
  if [ -z "$MISSING_SVC$MISSING_PORTS" ] && [ "$(systemctl is-system-running 2>/dev/null)" != starting ]; then break; fi
  [ "$i" -ge "$WAIT" ] && break
  sleep 5; i=$((i+5))
done
NEW_FAILED=$(systemctl list-units --type=service --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u | grep -Ev "$IGNORE_UNITS" | comm -23 - "$BASE/failed")
rm -f /tmp/.pw-now-svc.$$ /tmp/.pw-now-ports.$$ /tmp/.pw-base-svc.$$ /tmp/.pw-base-ports.$$

rc=0
echo "services in baseline: $(wc -l < "$BASE/services")"
if [ -n "$MISSING_SVC" ]; then echo "$MISSING_SVC" | sed 's/^/MISSING service (was active): /'; rc=1; fi
if [ -n "$MISSING_PORTS" ]; then echo "$MISSING_PORTS" | sed 's/^/MISSING port (was listening): /'; rc=1; fi
if [ -n "$NEW_FAILED" ]; then echo "$NEW_FAILED" | sed 's/^/NEW failed unit: /'; rc=1; fi
[ "$rc" = 0 ] && echo "PASS: all services and ports from the baseline are back, no new failed units"
exit $rc
