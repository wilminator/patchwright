#!/bin/sh
# Patchwright built-in: Linux - drain (generic)
# Takes this host out of service before its reboot. Does nothing until you
# fill in a setting, so the unchanged built-in is a harmless no-op.
# Set the values in the HA group dialog (the @param lines below declare the form).
# Steps, in order, each only when set:
#   1. create MAINT_FILE (a marker other tools, e.g. a load balancer
#      health endpoint, can look at)
#   2. run LB_HOOK (e.g. a curl call that disables this node in the load
#      balancer: curl -fsS -X POST https://lb.example/api/nodes/web1/drain)
#   3. stop STOP_SERVICES in the order given
# @param STOP_SERVICES services "Services to stop, in order"
# @param LB_HOOK text "Load balancer command (a non-zero exit fails the drain)"
# @param MAINT_FILE text "Marker file to create"
STOP_SERVICES=""      # e.g. "nginx php-fpm"
LB_HOOK=""            # a shell command; a non-zero exit fails the drain
MAINT_FILE=""         # e.g. /var/lib/patchwright/maintenance

SUDO=""
[ "$(id -u)" = 0 ] || SUDO="sudo -n"

if [ -z "$STOP_SERVICES$LB_HOOK$MAINT_FILE" ]; then
  echo "drain: nothing configured, no action taken"
  exit 0
fi
if [ -n "$MAINT_FILE" ]; then
  { mkdir -p "$(dirname "$MAINT_FILE")" 2>/dev/null && touch "$MAINT_FILE" 2>/dev/null; } ||
    { $SUDO mkdir -p "$(dirname "$MAINT_FILE")" && $SUDO touch "$MAINT_FILE"; } || exit 1
  echo "created $MAINT_FILE"
fi
if [ -n "$LB_HOOK" ]; then
  echo "running drain hook"
  sh -c "$LB_HOOK" || { echo "drain hook failed" >&2; exit 1; }
fi
for s in $STOP_SERVICES; do
  echo "stopping $s"
  $SUDO systemctl stop "$s" || { echo "could not stop $s" >&2; exit 1; }
done
echo "drain done"
