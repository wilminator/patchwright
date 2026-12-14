#!/bin/sh
# Patchwright built-in: Linux - drain (Pacemaker standby)
# Puts this node in standby so Pacemaker moves its resources away, and
# waits until none are left running here. Uses pcs, or crm as a fallback.
# @param WAIT number "Seconds to wait for the resources to move" default="300"
WAIT=300              # seconds to wait for the resources to move

SUDO=""
[ "$(id -u)" = 0 ] || SUDO="sudo -n"
NODE=$(uname -n)

if command -v pcs >/dev/null 2>&1; then
  $SUDO pcs node standby "$NODE" || exit 1
elif command -v crm >/dev/null 2>&1; then
  $SUDO crm node standby "$NODE" || exit 1
else
  echo "neither pcs nor crm found: is this a Pacemaker node?" >&2; exit 1
fi
echo "node $NODE is in standby"

command -v crm_mon >/dev/null 2>&1 || exit 0
i=0
while :; do
  running=$($SUDO crm_mon -1 -r 2>/dev/null | grep -E "Started.*( )$NODE( |\$)" | grep -c .)
  [ "$running" = 0 ] && { echo "no resources left on $NODE"; exit 0; }
  [ "$i" -ge "$WAIT" ] && { echo "resources still running on $NODE after ${WAIT}s" >&2; exit 1; }
  sleep 5; i=$((i+5))
done
