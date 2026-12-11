#!/bin/sh
# Patchwright built-in: Linux - resume (Pacemaker unstandby)
# Brings this node out of standby so Pacemaker may place resources on it again.
SUDO=""
[ "$(id -u)" = 0 ] || SUDO="sudo -n"
NODE=$(uname -n)
if command -v pcs >/dev/null 2>&1; then
  $SUDO pcs node unstandby "$NODE" || exit 1
elif command -v crm >/dev/null 2>&1; then
  $SUDO crm node online "$NODE" || exit 1
else
  echo "neither pcs nor crm found: is this a Pacemaker node?" >&2; exit 1
fi
echo "node $NODE is out of standby"
