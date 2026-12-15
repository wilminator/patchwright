#!/usr/bin/env bash
# Linux half of the Patchwright Hyper-V lab. New-PatchwrightLab.ps1 runs this
# inside WSL (never Git Bash) because the tools it needs (qemu-img to turn a
# cloud image into a Hyper-V disk, cloud-localds to build a cloud-init seed
# ISO) are one apt-get away on Linux and awkward on Windows.
#
#   linux-image.sh image <distro> <download-dir> <out.vhdx>
#       Download the distro's cloud image (once), check its SHA-256 and
#       convert it to a dynamic VHDX. ol8 also gets Hyper-V drivers added,
#       which needs root.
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

convert_image() {
  local src=$1 out=$2 fmt=${3:-qcow2}
  # Convert on the Linux file system (fast), then copy densely to Windows.
  local tmp
  tmp=$(mktemp -d)
  echo "Converting to VHDX ($fmt -> vhdx, dynamic) ..."
  qemu-img convert -p -f "$fmt" -O vhdx -o subformat=dynamic "$src" "$tmp/disk.vhdx"
  mkdir -p "$(dirname "$out")"
  copy_dense "$tmp/disk.vhdx" "$out"
  rm -rf "$tmp"
  echo "  wrote $out"
}

# Oracle Linux 8's KVM image ships only the kernel-uek-core package, which has
# no Hyper-V disk (hv_storvsc) or network (hv_netvsc) driver: on Hyper-V the
# VM stops in the initramfs, waiting for its root disk. Install the matching
# kernel-uek-modules package into the image and rebuild the initramfs; also
# repair its cloud-init (below). This mounts the image, so it runs as root
# (New-PatchwrightLab.ps1 uses "wsl -u root", which needs no password). A
# subshell, for the cleanup trap.
prepare_ol8_image() (
  src=$1 out=$2
  command -v vgchange >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lvm2; }
  work=$(mktemp -d -p /var/tmp) root=$work/root loop='' vg=''
  cleanup() {
    umount -R "$root" 2>/dev/null || true
    [[ -z $vg ]] || vgchange -an "$vg" >/dev/null 2>&1 || true
    [[ -z $loop ]] || losetup -d "$loop" || true
    rm -rf --one-file-system "$work"
  }
  trap cleanup EXIT
  echo "Adding the Hyper-V drivers to the image and fixing its cloud-init ..."
  qemu-img convert -f qcow2 -O raw "$src" "$work/disk.raw"
  loop=$(losetup -Pf --show "$work/disk.raw")
  pv='' boot=''
  for part in "$loop"p*; do
    case $(blkid -o value -s TYPE "$part" || true) in
      LVM2_member) pv=$part ;;
      xfs) boot=$part ;;
    esac
  done
  [[ -n $pv && -n $boot ]] || die "unexpected partitions in $src"
  vg=$(pvs --noheadings -o vg_name "$pv" | tr -d ' ')
  vgchange -ay "$vg" >/dev/null
  mkdir "$root"
  # Private: otherwise the mounts are copied into other mount namespaces
  # (systemd services) and the volume group stays busy afterwards.
  mount --bind "$root" "$root"
  mount --make-private "$root"
  mount -o nouuid "/dev/$vg/lv_root" "$root"
  mount -o nouuid "$boot" "$root/boot"
  mount --bind /dev "$root/dev"
  mount -t proc proc "$root/proc"
  mount -t sysfs sysfs "$root/sys"
  mount -t tmpfs tmpfs "$root/run"
  mount -t tmpfs tmpfs "$root/tmp"

  kver=$(ls "$root/usr/lib/modules" | sort -V | tail -n1)   # e.g. 5.15.0-...el8uek.x86_64
  rpm=kernel-uek-modules-$kver.rpm
  uek=${kver%%-*}   # upstream version, which names the UEK release
  case $uek in 5.15.0) repo=UEKR7 ;; 5.4.17) repo=UEKR6 ;; *) die "no UEK repository known for kernel $kver" ;; esac
  curl -fsSL "https://yum.oracle.com/repo/OracleLinux/OL8/$repo/x86_64/getPackage/$rpm" -o "$root/tmp/$rpm"
  chroot "$root" rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-oracle
  chroot "$root" rpm -K "/tmp/$rpm" | grep 'signatures OK' >/dev/null || die "bad signature on $rpm"
  chroot "$root" rpm -i "/tmp/$rpm"
  chroot "$root" depmod "$kver"
  initrd=/boot/initramfs-$kver.img
  chroot "$root" dracut -f --kver "$kver" "$initrd"
  for drv in hv_storvsc hv_netvsc; do
    # Not grep -q: it stops reading early, and pipefail then fails the line.
    chroot "$root" lsinitrd "$initrd" | grep "/$drv\.ko" || die "$drv is not in the new initramfs"
  done
  # Oracle's cloud-init 23.4-7.0.4 calls util.load_text_file, which it does
  # not have: network setup fails and "cloud-init status" stays at "error".
  ci=$(echo "$root"/usr/lib/python3*/site-packages/cloudinit)
  if ! grep -q '^def load_text_file' "$ci/util.py"; then
    { grep -rl --include='*.py' 'util\.load_text_file(' "$ci" || true; } |
      xargs -r sed -i 's/util\.load_text_file(/util.load_file(/g'
  fi
  # Without SELinux in WSL every file written above has no label, and OL8
  # enforces: relabel the whole image (package triggers touch files too).
  chroot "$root" setfiles -F -e /proc -e /sys -e /dev -e /run -e /tmp -e /boot/efi \
    /etc/selinux/targeted/contexts/files/file_contexts / /boot
  umount -R "$root"
  vgchange -an "$vg" >/dev/null; vg=
  losetup -d "$loop"; loop=
  convert_image "$work/disk.raw" "$out" raw
)

cmd_image() {
  local distro=$1 dl=$2 out=$3 base file sums=
  case $distro in
    ubuntu) # Ubuntu 24.04 LTS (Noble) generic cloud image, UEFI bootable.
      base=https://cloud-images.ubuntu.com/releases/noble/release
      file=ubuntu-24.04-server-cloudimg-amd64.img
      sums=SHA256SUMS ;;
    rocky)  # Rocky Linux 9 GenericCloud (RHEL 9 rebuild), UEFI + BIOS.
      base=https://dl.rockylinux.org/pub/rocky/9/images/x86_64
      file=Rocky-9-GenericCloud-Base.latest.x86_64.qcow2
      sums=CHECKSUM ;;
    # Extra distros of the scale profile: official cloud images, fetched over
    # HTTPS into the download folder once (no published-checksum check).
    debian11)   base=https://cloud.debian.org/images/cloud/bullseye/latest; file=debian-11-genericcloud-amd64.qcow2 ;;
    debian12)   base=https://cloud.debian.org/images/cloud/bookworm/latest; file=debian-12-genericcloud-amd64.qcow2 ;;
    debian13)   base=https://cloud.debian.org/images/cloud/trixie/latest; file=debian-13-genericcloud-amd64.qcow2 ;;
    ubuntu2204) base=https://cloud-images.ubuntu.com/releases/jammy/release; file=ubuntu-22.04-server-cloudimg-amd64.img ;;
    alma8)      base=https://repo.almalinux.org/almalinux/8/cloud/x86_64/images; file=AlmaLinux-8-GenericCloud-latest.x86_64.qcow2 ;;
    alma9)      base=https://repo.almalinux.org/almalinux/9/cloud/x86_64/images; file=AlmaLinux-9-GenericCloud-latest.x86_64.qcow2 ;;
    alma10)     base=https://repo.almalinux.org/almalinux/10/cloud/x86_64/images; file=AlmaLinux-10-GenericCloud-latest.x86_64.qcow2 ;;
    rocky8)     base=https://dl.rockylinux.org/pub/rocky/8/images/x86_64; file=Rocky-8-GenericCloud-Base.latest.x86_64.qcow2 ;;
    centos7)    base=https://cloud.centos.org/centos/7/images; file=CentOS-7-x86_64-GenericCloud.qcow2 ;;
    stream9)    base=https://cloud.centos.org/centos/9-stream/x86_64/images; file=CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2 ;;
    stream10)   base=https://cloud.centos.org/centos/10-stream/x86_64/images; file=CentOS-Stream-GenericCloud-10-latest.x86_64.qcow2 ;;
    fedora44)   base=https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images; file=Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2 ;;
    fedora45)   base=https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images; file=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 ;;
    leap156)    base=https://download.opensuse.org/distribution/leap/15.6/appliances; file=openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2 ;;
    leap160)    base=https://download.opensuse.org/distribution/leap/16.0/appliances; file=Leap-16.0-Minimal-VM.x86_64-Cloud.qcow2 ;;
    ol8)        base=https://yum.oracle.com/templates/OracleLinux/OL8/u10/x86_64; file=OL8U10_x86_64-kvm-b287.qcow2 ;;
    ol9)        base=https://yum.oracle.com/templates/OracleLinux/OL9/u8/x86_64; file=OL9U8_x86_64-kvm-b293.qcow2 ;;
    ol10)       base=https://yum.oracle.com/templates/OracleLinux/OL10/u1/x86_64; file=OL10U1_x86_64-kvm-b291.qcow2 ;;
    al2023)     base=https://cdn.amazonlinux.com/al2023/os-images/latest/kvm; file=$(cd "$dl" 2>/dev/null && ls al2023-kvm-*.qcow2 2>/dev/null | tail -n1) ;;
    # Preview: download the KVM qcow2 from https://cdn-al2027.amazonlinux.com/os-images/latest/
    # (see "Download Amazon Linux 2027 images" in the AL2027 user guide) into $dl by hand.
    al2027)     base=; file=$(cd "$dl" 2>/dev/null && ls al2027*-kvm-*.qcow2 2>/dev/null | tail -n1) ;;
    al2)        base=https://cdn.amazonlinux.com/os-images/latest/kvm; file=$(cd "$dl" 2>/dev/null && ls amzn2-kvm-*.qcow2 2>/dev/null | tail -n1) ;;
    # RHEL needs a Red Hat sign-in: put the "KVM Guest Image" files here by hand.
    rhel8)      base=; file=rhel-8.10-x86_64-kvm.qcow2 ;;
    rhel9)      base=; file=rhel-9.9-x86_64-kvm.qcow2 ;;
    rhel10)     base=; file=rhel-10.3-x86_64-kvm.qcow2 ;;
    *) die "unknown distro '$distro'" ;;
  esac
  [[ $distro != ol8 || $EUID -eq 0 ]] || die "the ol8 image must be prepared as root (wsl -u root)"
  need_tools
  mkdir -p "$dl"
  if [[ -z ${sums:-} ]]; then
    [[ -n $file ]] || die "no image for $distro in $dl (download it first)"
    if [[ ! -f $dl/$file ]]; then
      [[ -n $base ]] || die "put $file into $dl"
      curl -fL --progress-bar "$base/$file" -o "$dl/$file.part" && mv -f "$dl/$file.part" "$dl/$file"
    fi
    if [[ $distro == ol8 ]]; then prepare_ol8_image "$dl/$file" "$out"
    else convert_image "$dl/$file" "$out"; fi
    return
  fi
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
  convert_image "$dl/$file" "$out"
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
  image) [[ $# -eq 4 ]] || die "usage: image <distro> <download-dir> <out.vhdx>"; cmd_image "$2" "$3" "$4" ;;
  seed)  [[ $# -eq 3 ]] || die "usage: seed <dir> <out.iso>"; cmd_seed "$2" "$3" ;;
  *) die "usage: linux-image.sh image|seed ..." ;;
esac
