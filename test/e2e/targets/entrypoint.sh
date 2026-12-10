#!/bin/sh
# entrypoint.sh - start sshd in an e2e test target container.
#
# The CI job mounts the public half of a throwaway SSH key at
# /e2e/authorized_key. sshd is strict about who owns authorized_keys
# (StrictModes), and a bind-mounted file is owned by the CI runner's uid, so
# we copy it into place with the right owner instead of mounting it there.
set -eu
install -d -o patchwright -g patchwright -m 0700 /home/patchwright/.ssh
install -o patchwright -g patchwright -m 0600 /e2e/authorized_key /home/patchwright/.ssh/authorized_keys
ssh-keygen -A >/dev/null          # create host keys (fresh for every container)
mkdir -p /run/sshd                # Debian/Ubuntu sshd needs this directory
exec /usr/sbin/sshd -D -e         # foreground, log to stderr (docker logs)
