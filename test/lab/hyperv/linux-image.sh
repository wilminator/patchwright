#!/usr/bin/env bash
# Linux half of the Patchwright Hyper-V lab. New-PatchwrightLab.ps1 runs this
# inside WSL (never Git Bash) because the tools it needs (qemu-img to turn a
# cloud image into a Hyper-V disk, cloud-localds to build a cloud-init seed
# ISO) are one apt-get away on Linux and awkward on Windows.
#
#   linux-image.sh image <ubuntu|rocky> <download-dir> <out.vhdx>
#       Download the distro's cloud image (once), check its SHA-256 and
#       convert it to a dynamic VHDX.
#   linux-image.sh seed <dir-with-user-data> <out.iso>
#       Build the cloud-init "NoCloud" seed ISO (volume label cidata) from
#       user-data, meta-data and network-config in that directory. The lab
#       password is read from stdin and hashed into user-data.
#
# Paths are Linux paths (/mnt/c/..., /mnt/d/...); the PowerShell side
# converts them with wslpath.
set -euo pipefail

die() { echo "linux-image.sh: $*" >&2; exit 1; }

need_tools() {
  local missing=()
  command -v qemu-img     >/dev/null || missing+=(qemu-utils)
  command -v cloud-localds >/dev/null || missing+=(cloud-image-utils)
  command -v openssl      >/dev/null || missing+=(openssl)
  command -v curl         >/dev/null || missing+=(curl)
  if ((${#missing[@]})); then
    command -v apt-get >/dev/null || die "install ${missing[*]} in your WSL distro first"
    echo "Installing ${missing[*]} in WSL (sudo may ask for your WSL password)..."
    sudo apt-get update -qq
    sudo apt-get install -y -qq "${missing[@]}"
  fi
}

# Write the file to a Windows drive without holes. qemu-img writes sparse
# files; Hyper-V refuses a VHDX that NTFS marks as sparse ("Virtual hard disk
# files must be uncompressed and unencrypted and must not be sparse").
copy_dense() { cp --sparse=never "$1" "$2.tmp" && mv -f "$2.tmp" "$2"; }

cmd_image() {
  local distro=$1 dl=$2 out=$3 base file sums
  case $distro in
    ubuntu) # Ubuntu 24.04 LTS (Noble) generic cloud image, UEFI bootable.
      base=https://cloud-images.ubuntu.com/releases/noble/release
      file=ubuntu-24.04-server-cloudimg-amd64.img
      sums=SHA256SUMS ;;
    rocky)  # Rocky Linux 9 GenericCloud (RHEL 9 rebuild), UEFI + BIOS.
      base=https://dl.rockylinux.org/pub/rocky/9/images/x86_64
      file=Rocky-9-GenericCloud-Base.latest.x86_64.qcow2
      sums=CHECKSUM ;;
    *) die "unknown distro '$distro' (ubuntu or rocky)" ;;
  esac
  need_tools
  mkdir -p "$dl"
  echo "Checking $file ..."
  curl -fsSL "$base/$sums" -o "$dl/$distro.$sums"
  # Ubuntu: "<hash> *<file>". Rocky: "SHA256 (<file>) = <hash>".
  local want
  want=$(awk -v f="$file" '
    $2 == "*" f || $2 == f { print $1; exit }
    $1 == "SHA256" && $2 == "(" f ")" { print $4; exit }' "$dl/$distro.$sums")
  [[ -n $want ]] || die "no checksum for $file in $base/$sums"
  if [[ -f $dl/$file ]] && echo "$want  $dl/$file" | sha256sum -c --quiet 2>/dev/null; then
    echo "  already downloaded and verified"
  else
    echo "  downloading $base/$file"
    curl -fL --progress-bar "$base/$file" -o "$dl/$file.part"
    echo "$want  $dl/$file.part" | sha256sum -c --quiet || die "checksum mismatch for $file"
    mv -f "$dl/$file.part" "$dl/$file"
  fi
  # Convert on the Linux file system (fast), then copy densely to Windows.
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  echo "Converting to VHDX (qcow2 -> vhdx, dynamic) ..."
  qemu-img convert -p -f qcow2 -O vhdx -o subformat=dynamic "$dl/$file" "$tmp/disk.vhdx"
  mkdir -p "$(dirname "$out")"
  copy_dense "$tmp/disk.vhdx" "$out"
  echo "  wrote $out"
}

cmd_seed() {
  local dir=$1 out=$2 pw hash tmp
  need_tools
  IFS= read -r pw || true
  pw=${pw%$'\r'}   # PowerShell pipes "text\r\n"
  [[ -n $pw ]] || die "no password on stdin"
  # SHA-512 crypt, the format /etc/shadow uses; the plain password never
  # lands on the seed disk.
  hash=$(printf '%s' "$pw" | openssl passwd -6 -stdin)
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  # The PowerShell side writes these files with CRLF line endings: strip them.
  for f in user-data meta-data network-config; do
    tr -d '\r' < "$dir/$f" > "$tmp/$f"
  done
  # '|' never appears in a crypt hash, so it is a safe sed delimiter.
  sed -i "s|__PASSWORD_HASH__|$hash|" "$tmp/user-data"
  cloud-localds --network-config="$tmp/network-config" "$tmp/seed.iso" "$tmp/user-data" "$tmp/meta-data"
  copy_dense "$tmp/seed.iso" "$out"
  echo "  wrote $out"
}

case ${1:-} in
  image) [[ $# -eq 4 ]] || die "usage: image <ubuntu|rocky> <download-dir> <out.vhdx>"; cmd_image "$2" "$3" "$4" ;;
  seed)  [[ $# -eq 3 ]] || die "usage: seed <dir> <out.iso>"; cmd_seed "$2" "$3" ;;
  *) die "usage: linux-image.sh image|seed ..." ;;
esac
