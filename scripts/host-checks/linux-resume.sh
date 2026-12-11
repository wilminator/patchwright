#!/bin/sh
# Patchwright host check: RESUME (Linux, POSIX sh). Use as a group's resume
# script, after validation passed.
#
# Runs RESUME_CMD (if set) to put the host back in service, then retires the
# recording of linux-drain.sh (kept as *.prev) so a later run cannot compare
# against an old one. Exit 0 = back in service.
#
# Settings: edit these lines when you add the script to Patchwright.
RESUME_CMD=""           # e.g. "pcs node unstandby" or "systemctl start haproxy"
STATE_DIR=/var/tmp/patchwright-host-checks-$(id -un)   # same as in linux-drain.sh

set -u
if [ -n "$RESUME_CMD" ]; then
    echo "resuming: $RESUME_CMD"
    sh -c "$RESUME_CMD" || { echo "resume command failed"; exit 1; }
fi
for f in services.running units.failed ports.tcp recorded.at; do
    [ -f "$STATE_DIR/$f" ] && mv -f "$STATE_DIR/$f" "$STATE_DIR/$f.prev"
done
echo "back in service"
exit 0
