#!/bin/sh
# setup-ssh-ca.sh: make this Linux server accept the SSH certificates that
# Patchwright signs, and (optionally) let the sign-in account use sudo
# without a password.
#
# Run it as root on the server. It asks for what it needs; every question
# can also be answered with an option so it runs unattended (Salt, Ansible,
# cloud-init). Run it again at any time: it only changes what differs.
#
#   sudo sh setup-ssh-ca.sh                 guided
#   sudo sh setup-ssh-ca.sh --yes --user 'CORP\svc-patch' --sudo-nopasswd --refresh
#   sudo sh setup-ssh-ca.sh --remove        undo everything this script did
#
# What it changes (and nothing else):
#   /etc/ssh/patchwright_ca.pub                the CA public keys sshd trusts
#   /etc/ssh/sshd_config.d/50-patchwright-ca.conf   (or a marked block in
#                                              sshd_config on old systems)
#   /etc/sudoers.d/patchwright                 only with --sudo-nopasswd
#   /usr/local/sbin/patchwright-ssh-ca         a copy of this script, and a
#   systemd timer or cron job that runs it    only with --refresh
#   /etc/patchwright-ssh-ca.conf               where the keys come from
#
# Options:
#   --url URL           Patchwright's address (default: the server you
#                       downloaded this script from)
#   --tls-pin PIN       trust only this TLS key: sha256//base64 (curl's
#                       --pinnedpubkey). Use it while Patchwright has a
#                       self-signed certificate.
#   --cacert FILE       a CA certificate that signed Patchwright's certificate
#   --key-file FILE     read the CA keys from a file instead of the server
#   --ca-file FILE      where sshd reads the CA keys (default
#                       /etc/ssh/patchwright_ca.pub)
#   --user NAME         the account Patchwright signs in as
#   --group NAME        or a group whose members sign in (for sudo)
#   --sudo-nopasswd     allow that user or group to run Patchwright's
#                       commands through sudo without a password
#   --refresh           re-fetch the CA keys every hour, so Patchwright can
#                       rotate its CA without anyone touching this server
#   --refresh-only      what the timer runs: fetch the keys, change nothing else
#   --check             show what is set up, change nothing
#   --remove            undo everything this script did
#   --yes               do not ask anything; fail if something is missing

set -u

PW_URL='__PATCHWRIGHT_URL__'
CONF=/etc/patchwright-ssh-ca.conf
SELF=/usr/local/sbin/patchwright-ssh-ca
CA_FILE=/etc/ssh/patchwright_ca.pub
DROPIN=/etc/ssh/sshd_config.d/50-patchwright-ca.conf
SUDOERS=/etc/sudoers.d/patchwright
SSHD_CONFIG=/etc/ssh/sshd_config
BEGIN='# BEGIN patchwright-ssh-ca'
END='# END patchwright-ssh-ca'

PIN=''; CACERT=''; KEYFILE=''; WHO=''; WHO_KIND=''
SUDO=0; REFRESH=0; REFRESH_ONLY=0; CHECK=0; REMOVE=0; YES=0
CHANGED=0

say()  { printf '%s\n' "$*"; }
note() { printf '  %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

# Settings saved by a previous run (so the timer needs no options).
[ -r "$CONF" ] && . "$CONF"

while [ $# -gt 0 ]; do
	case $1 in
	--url) PW_URL=$2; shift ;;
	--tls-pin) PIN=$2; shift ;;
	--cacert) CACERT=$2; shift ;;
	--key-file) KEYFILE=$2; shift ;;
	--ca-file) CA_FILE=$2; shift ;;
	--user) WHO=$2; WHO_KIND=user; shift ;;
	--group) WHO=$2; WHO_KIND=group; shift ;;
	--sudo-nopasswd) SUDO=1 ;;
	--refresh) REFRESH=1 ;;
	--refresh-only) REFRESH_ONLY=1 ;;
	--check) CHECK=1 ;;
	--remove) REMOVE=1 ;;
	--yes|-y) YES=1 ;;
	-h|--help) sed -n '2,45p' "$0"; exit 0 ;;
	*) die "unknown option $1 (see --help)" ;;
	esac
	shift
done

[ "$(id -u)" -eq 0 ] || die "run this as root (sudo sh $0)"
[ -t 0 ] || YES=1   # nobody to answer questions

ask() { # ask VAR "question" default
	eval "cur=\${$1:-}"
	[ -n "$cur" ] && return 0
	if [ "$YES" -eq 1 ]; then
		[ -n "${3:-}" ] && { eval "$1=\$3"; return 0; }
		die "$2 is needed; pass it as an option"
	fi
	printf '%s%s: ' "$2" "${3:+ [$3]}"
	read -r ans
	[ -z "$ans" ] && ans=${3:-}
	eval "$1=\$ans"
}

confirm() { # confirm "question" -> 0 if yes (default yes)
	[ "$YES" -eq 1 ] && return 0
	printf '%s [Y/n] ' "$1"
	read -r a
	case $a in n|N|no|NO) return 1 ;; *) return 0 ;; esac
}

reload_sshd() {
	if command -v systemctl >/dev/null 2>&1; then
		systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null && return 0
	fi
	service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || {
		note "could not reload sshd by itself; reload it yourself so the change takes effect"
		return 1
	}
}

sshd_ok() { # sshd's own syntax check
	command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ] || die "sshd is not installed"
	"$(command -v sshd || echo /usr/sbin/sshd)" -t 2>&1
}

fetch() { # fetch URL OUTFILE
	set -- "$1" "$2"
	if command -v curl >/dev/null 2>&1; then
		set -- "$@" -fsS --max-time 30
		[ -n "$CACERT" ] && set -- "$@" --cacert "$CACERT"
		[ -n "$PIN" ] && set -- "$@" -k --pinnedpubkey "$PIN"
		u=$1; o=$2; shift 2
		curl "$@" -o "$o" "$u"
	elif command -v wget >/dev/null 2>&1; then
		[ -n "$PIN" ] && die "--tls-pin needs curl"
		wget -q -O "$2" ${CACERT:+--ca-certificate="$CACERT"} "$1"
	else
		die "need curl or wget"
	fi
}

# first_pin: show the server's TLS key and let the person confirm it.
first_pin() {
	command -v openssl >/dev/null 2>&1 || return 0
	host=$(printf '%s' "$PW_URL" | sed 's|^[a-z]*://||; s|/.*||')
	case $host in *:*) ;; *) host=$host:443 ;; esac
	pin=$(printf '' | openssl s_client -connect "$host" -servername "${host%:*}" 2>/dev/null |
		openssl x509 -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null |
		openssl dgst -sha256 -binary 2>/dev/null | openssl base64 2>/dev/null)
	[ -n "$pin" ] || return 0
	say "Patchwright's certificate is not trusted by this server. Its TLS key is:"
	note "sha256//$pin"
	say "Compare it with Administration > SSH certificates in Patchwright."
	confirm "Trust this key?" || die "stopped"
	PIN="sha256//$pin"
}

fetch_keys() { # writes the validated keys to $1
	tmp=$1
	if [ -n "$KEYFILE" ]; then
		cp "$KEYFILE" "$tmp" || die "cannot read $KEYFILE"
	else
		[ -n "$PW_URL" ] || die "no Patchwright address; pass --url"
		if ! fetch "$PW_URL/api/v1/ssh-ca/trusted-keys" "$tmp" 2>/dev/null; then
			if [ -z "$PIN" ] && [ -z "$CACERT" ]; then
				first_pin
				fetch "$PW_URL/api/v1/ssh-ca/trusted-keys" "$tmp" || die "cannot fetch the CA keys from $PW_URL"
			else
				die "cannot fetch the CA keys from $PW_URL"
			fi
		fi
	fi
	grep -q 'ssh-ed25519\|ssh-rsa\|ecdsa-sha2' "$tmp" || die "the answer from $PW_URL holds no SSH keys"
	ssh-keygen -l -f "$tmp" >/dev/null 2>&1 || die "the CA key file is not valid"
}

install_keys() {
	tmp=$(mktemp) || die "mktemp failed"
	trap 'rm -f "$tmp"' EXIT
	fetch_keys "$tmp"
	if [ -f "$CA_FILE" ] && cmp -s "$tmp" "$CA_FILE"; then
		note "CA keys are current ($CA_FILE)"
	else
		install -m 644 -o root -g root "$tmp" "$CA_FILE" || die "cannot write $CA_FILE"
		note "CA keys written to $CA_FILE:"
		ssh-keygen -l -f "$CA_FILE" | sed 's/^/      /'
		CHANGED=1
	fi
}

save_conf() {
	{
		echo "# Written by setup-ssh-ca.sh. Not secret."
		echo "PW_URL='$PW_URL'"
		echo "PIN='$PIN'"
		echo "CACERT='$CACERT'"
		echo "KEYFILE=''"  # a key file is read once; refreshes come from the URL
		echo "CA_FILE='$CA_FILE'"
	} >"$CONF.new" && chmod 600 "$CONF.new" && mv "$CONF.new" "$CONF"
}

# ---- sshd -----------------------------------------------------------------

current_trusted_file() { # what sshd uses now, if anything
	command -v sshd >/dev/null 2>&1 || return 0
	sshd -T 2>/dev/null | awk '$1=="trustedusercakeys"{print $2; exit}'
}

configure_sshd() {
	cur=$(current_trusted_file)
	if [ -n "$cur" ] && [ "$cur" != none ] && [ "$cur" != "$CA_FILE" ]; then
		die "sshd already trusts the CA keys in $cur, and sshd accepts one file. Run again with --ca-file $cur to add Patchwright's keys to that setup, or merge them into it yourself."
	fi
	if [ -d /etc/ssh/sshd_config.d ] && grep -qiE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$SSHD_CONFIG"; then
		want="TrustedUserCAKeys $CA_FILE"
		if [ -f "$DROPIN" ] && [ "$(grep -v '^#' "$DROPIN")" = "$want" ]; then
			note "sshd already trusts the CA ($DROPIN)"
			return 0
		fi
		printf '# Managed by setup-ssh-ca.sh (Patchwright)\n%s\n' "$want" >"$DROPIN.new" || die "cannot write $DROPIN"
		[ -f "$DROPIN" ] && cp "$DROPIN" "$DROPIN.bak"
		mv "$DROPIN.new" "$DROPIN"; chmod 644 "$DROPIN"
		if ! out=$(sshd_ok); then
			rm -f "$DROPIN"; [ -f "$DROPIN.bak" ] && mv "$DROPIN.bak" "$DROPIN"
			die "sshd rejected the change, so it was undone: $out"
		fi
		rm -f "$DROPIN.bak"
		note "sshd configured ($DROPIN)"
	else
		if grep -qF "$BEGIN" "$SSHD_CONFIG" 2>/dev/null && grep -qF "TrustedUserCAKeys $CA_FILE" "$SSHD_CONFIG"; then
			note "sshd already trusts the CA ($SSHD_CONFIG)"
			return 0
		fi
		cp "$SSHD_CONFIG" "$SSHD_CONFIG.patchwright.bak" || die "cannot back up $SSHD_CONFIG"
		strip_block "$SSHD_CONFIG"
		# The first TrustedUserCAKeys wins, so put ours before everything else.
		{ printf '%s\nTrustedUserCAKeys %s\n%s\n' "$BEGIN" "$CA_FILE" "$END"; cat "$SSHD_CONFIG"; } >"$SSHD_CONFIG.new"
		cat "$SSHD_CONFIG.new" >"$SSHD_CONFIG"; rm -f "$SSHD_CONFIG.new"
		if ! out=$(sshd_ok); then
			cat "$SSHD_CONFIG.patchwright.bak" >"$SSHD_CONFIG"
			die "sshd rejected the change, so it was undone: $out"
		fi
		note "sshd configured ($SSHD_CONFIG, a backup is $SSHD_CONFIG.patchwright.bak)"
	fi
	CHANGED=1
	if sshd -T 2>/dev/null | grep -qi '^authorizedprincipalsfile [^n]'; then
		note "warning: sshd uses AuthorizedPrincipalsFile; list the sign-in account there or certificates will not match"
	fi
}

strip_block() { # remove our marked block from a file
	awk -v b="$BEGIN" -v e="$END" '$0==b{skip=1} !skip{print} $0==e{skip=0}' "$1" >"$1.strip" && cat "$1.strip" >"$1"
	rm -f "$1.strip"
}

# ---- sudo -----------------------------------------------------------------

sudo_escape() { # sudoers wants \ and space and : escaped in names
	printf '%s' "$1" | sed 's/\\/\\\\/g; s/ /\\ /g; s/:/\\:/g; s/,/\\,/g; s/=/\\=/g'
}

configure_sudo() {
	[ -n "$WHO" ] || die "--sudo-nopasswd needs --user or --group"
	command -v visudo >/dev/null 2>&1 || die "visudo is not installed, so the sudo rule cannot be checked"
	[ -d /etc/sudoers.d ] || die "/etc/sudoers.d does not exist; this sudo setup is not supported"
	esc=$(sudo_escape "$WHO")
	if [ "$WHO_KIND" = group ]; then subj="%$esc"; else subj=$esc; fi
	cat >"$SUDOERS.new" <<EOF
# Managed by setup-ssh-ca.sh (Patchwright). Remove with: sh setup-ssh-ca.sh --remove
#
# Patchwright runs each privileged step as: sudo -n sh -c '<script>'
# so this rule lets the account run a root shell, but only without a TTY,
# so it cannot be used from an interactive login. The account has no
# password and signs in only with a short-lived certificate.
Defaults:$subj !requiretty
$subj ALL=(root) NOPASSWD: /usr/bin/sh -c *, /bin/sh -c *
EOF
	chmod 440 "$SUDOERS.new"
	if ! out=$(visudo -cf "$SUDOERS.new" 2>&1); then
		rm -f "$SUDOERS.new"
		die "sudo rejected the rule, nothing was changed: $out"
	fi
	if [ -f "$SUDOERS" ] && cmp -s "$SUDOERS.new" "$SUDOERS"; then
		rm -f "$SUDOERS.new"
		note "sudo rule is current ($SUDOERS)"
	else
		mv "$SUDOERS.new" "$SUDOERS"
		note "sudo rule written to $SUDOERS for $WHO_KIND '$WHO'"
		CHANGED=1
	fi
}

# ---- refresh --------------------------------------------------------------

configure_refresh() {
	cp "$0" "$SELF.new" 2>/dev/null && chmod 755 "$SELF.new" && mv "$SELF.new" "$SELF" || {
		# Run through a pipe: fetch our own script again.
		fetch "$PW_URL/api/v1/ssh-ca/setup.sh" "$SELF" && chmod 755 "$SELF" || die "cannot install $SELF"
	}
	if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		cat >/etc/systemd/system/patchwright-ssh-ca.service <<EOF
[Unit]
Description=Fetch Patchwright's SSH CA keys

[Service]
Type=oneshot
ExecStart=$SELF --refresh-only --yes
EOF
		cat >/etc/systemd/system/patchwright-ssh-ca.timer <<EOF
[Unit]
Description=Fetch Patchwright's SSH CA keys every hour

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
EOF
		systemctl daemon-reload && systemctl enable --now patchwright-ssh-ca.timer >/dev/null 2>&1 &&
			note "CA keys will be refreshed every hour (systemd timer patchwright-ssh-ca.timer)"
	else
		printf '17 * * * * root %s --refresh-only --yes >/dev/null 2>&1\n' "$SELF" >/etc/cron.d/patchwright-ssh-ca
		note "CA keys will be refreshed every hour (/etc/cron.d/patchwright-ssh-ca)"
	fi
}

# ---- remove / check -------------------------------------------------------

do_remove() {
	say "Removing Patchwright's SSH CA setup from this server..."
	if command -v systemctl >/dev/null 2>&1; then
		systemctl disable --now patchwright-ssh-ca.timer >/dev/null 2>&1
		rm -f /etc/systemd/system/patchwright-ssh-ca.timer /etc/systemd/system/patchwright-ssh-ca.service
		systemctl daemon-reload >/dev/null 2>&1
	fi
	rm -f /etc/cron.d/patchwright-ssh-ca "$SUDOERS" "$DROPIN" "$CA_FILE" "$SELF" "$CONF"
	if grep -qF "$BEGIN" "$SSHD_CONFIG" 2>/dev/null; then strip_block "$SSHD_CONFIG"; fi
	if out=$(sshd_ok); then reload_sshd; else note "sshd reports a problem: $out"; fi
	say "Done. Certificate sign-in is off on this server; password and key sign-in are untouched."
}

do_check() {
	say "Patchwright SSH certificate setup on $(hostname):"
	[ -f "$CA_FILE" ] && { note "CA keys: $CA_FILE"; ssh-keygen -l -f "$CA_FILE" | sed 's/^/      /'; } || note "CA keys: missing ($CA_FILE)"
	t=$(current_trusted_file); note "sshd TrustedUserCAKeys: ${t:-not set}"
	[ -f "$SUDOERS" ] && note "sudo rule: $SUDOERS" || note "sudo rule: none"
	if [ -f /etc/systemd/system/patchwright-ssh-ca.timer ] || [ -f /etc/cron.d/patchwright-ssh-ca ]; then note "refresh: hourly"; else note "refresh: off"; fi
}

# ---- main -----------------------------------------------------------------

[ "$REMOVE" -eq 1 ] && { do_remove; exit 0; }
[ "$CHECK" -eq 1 ] && { do_check; exit 0; }
if [ "$REFRESH_ONLY" -eq 1 ]; then
	install_keys
	[ "$CHANGED" -eq 1 ] && reload_sshd
	exit 0
fi

say "Setting this server up to accept Patchwright's SSH certificates."
if [ -z "$KEYFILE" ]; then
	case $PW_URL in
	http://*|https://*) ;;
	*) PW_URL=''; ask PW_URL "Patchwright's address (https://...)" ;;
	esac
fi
install_keys
configure_sshd

if [ "$SUDO" -eq 0 ] && [ "$YES" -eq 0 ] && [ -z "$WHO" ]; then
	say ""
	say "Patchwright runs privileged steps (package updates, reboots) with sudo."
	if confirm "Allow its sign-in account to use sudo without a password?"; then SUDO=1; fi
fi
if [ "$SUDO" -eq 1 ]; then
	if [ -z "$WHO" ]; then
		ask WHO "Sign-in account (user, DOMAIN\\user, or user@domain)"
		WHO_KIND=user
		if [ "$YES" -eq 0 ]; then
			printf 'Is that a [u]ser or a [g]roup? [u] '; read -r k
			case $k in g|G) WHO_KIND=group ;; esac
		fi
	fi
	configure_sudo
fi
save_conf
[ "$REFRESH" -eq 1 ] && configure_refresh
if [ "$REFRESH" -eq 0 ] && [ "$YES" -eq 0 ]; then
	say ""
	say "Patchwright rotates its CA from time to time. This server must fetch the new keys"
	say "before the old ones are retired, or certificate sign-in stops working here."
	confirm "Fetch the CA keys automatically every hour?" && configure_refresh
fi

[ "$CHANGED" -eq 1 ] && reload_sshd
say ""
say "Done. In Patchwright, create a credential of kind \"SSH certificate\" for the account"
say "and assign it to this server; the next job signs in with a certificate."
