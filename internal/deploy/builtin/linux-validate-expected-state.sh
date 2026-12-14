#!/bin/sh
# Patchwright built-in: Linux - validate expected services and ports
# Passes only when every listed service is active and every listed port is
# listening. Nothing needs to be captured before the reboot. The script
# waits up to WAIT seconds, then names exactly what is missing.
#
# Fill in the lists in the plan, group or server settings form (the @param lines below).
# @param SERVICES services "Services that must be active" default="sshd"
# @param TCP_PORTS ports "TCP ports that must be listening" default="22"
# @param UDP_PORTS ports "UDP ports that must be listening"
# @param WAIT number "Seconds to wait for everything to come up" default="300"
SERVICES="sshd"                # services that MUST be active, space separated (".service" optional), e.g. "sshd nginx"
TCP_PORTS="22"                 # TCP ports that MUST be listening, e.g. "22 443"
UDP_PORTS=""                   # UDP ports that MUST be listening, e.g. "123"
WAIT=300                       # seconds to wait for everything to come up

command -v systemctl >/dev/null 2>&1 || { echo "systemctl not found" >&2; exit 1; }

# Local address is the 4th column of both "ss -H -tln" and "netstat -tln".
ports_of() {  # $1 = t|u
  if command -v ss >/dev/null 2>&1; then ss -H -${1}ln 2>/dev/null; else netstat -${1}ln 2>/dev/null | grep -E '^(tcp|udp)'; fi |
    awk '{n=split($4,a,":"); print a[n]}'
}

check() {
  MISSING=""
  for s in $SERVICES; do
    case "$s" in *.*) ;; *) s=$s.service;; esac
    systemctl is-active --quiet "$s" 2>/dev/null || MISSING="$MISSING
service $s is not active"
  done
  if [ -n "$TCP_PORTS" ]; then
    T=$(ports_of t)
    for p in $TCP_PORTS; do echo "$T" | grep -qx "$p" || MISSING="$MISSING
tcp port $p is not listening"; done
  fi
  if [ -n "$UDP_PORTS" ]; then
    U=$(ports_of u)
    for p in $UDP_PORTS; do echo "$U" | grep -qx "$p" || MISSING="$MISSING
udp port $p is not listening"; done
  fi
}

i=0
while :; do
  check
  [ -z "$MISSING" ] && break
  [ "$i" -ge "$WAIT" ] && break
  sleep 5; i=$((i+5))
done
if [ -n "$MISSING" ]; then
  echo "FAIL after ${i}s:$MISSING"
  exit 1
fi
echo "PASS: services [$SERVICES] active, tcp [$TCP_PORTS] and udp [$UDP_PORTS] listening"
