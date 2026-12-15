#!/bin/bash
# "ssh.exe" for the Hyper-V lab scripts: Windows' null device becomes /dev/null.
args=()
for a in "$@"; do
  case $a in
    NUL) a=/dev/null ;;
    *=NUL) a=${a%NUL}/dev/null ;;
  esac
  args+=("$a")
done
exec ssh "${args[@]}"
