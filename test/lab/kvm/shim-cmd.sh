#!/bin/bash
# "cmd.exe /c <line>" for the Hyper-V lab scripts, which use it to run ssh with
# redirections that Windows PowerShell 5.1 gets wrong. sh runs the same line.
[[ $1 == /c ]] || { echo "cmd.exe shim: only /c is supported" >&2; exit 2; }
shift
line=$(printf '%s' "$*" | sed -e 's/ NUL\b/ \/dev\/null/g' -e 's/=NUL\b/=\/dev\/null/g')
exec sh -c "$line"
