#!/bin/sh
# Patchwright built-in: Linux - resume (generic)
# Puts this host back into service after its reboot validated. The mirror
# of "Linux - drain (generic)": keep both scripts' settings in step.
# Does nothing until you fill in a setting.
# Steps, in order, each only when set:
#   1. start START_SERVICES in the order given
#   2. run LB_HOOK (e.g. a curl call that re-enables this node)
#   3. remove MAINT_FILE
# @param START_SERVICES services "Services to start, in order"
# @param LB_HOOK text "Load balancer command (a non-zero exit fails the resume)"
# @param MAINT_FILE text "Marker file to remove (the one the drain created)"
START_SERVICES=""     # e.g. "php-fpm nginx" (services that are not enabled at boot)
LB_HOOK=""            # a shell command; a non-zero exit fails the resume
MAINT_FILE=""         # the same path the drain script created

SUDO=""
[ "$(id -u)" = 0 ] || SUDO="sudo -n"

if [ -z "$START_SERVICES$LB_HOOK$MAINT_FILE" ]; then
  echo "resume: nothing configured, no action taken"
  exit 0
fi
for s in $START_SERVICES; do
  echo "starting $s"
  $SUDO systemctl start "$s" || { echo "could not start $s" >&2; exit 1; }
done
if [ -n "$LB_HOOK" ]; then
  echo "running resume hook"
  sh -c "$LB_HOOK" || { echo "resume hook failed" >&2; exit 1; }
fi
if [ -n "$MAINT_FILE" ]; then
  { rm -f "$MAINT_FILE" 2>/dev/null || $SUDO rm -f "$MAINT_FILE"; } && echo "removed $MAINT_FILE"
fi
echo "resume done"
