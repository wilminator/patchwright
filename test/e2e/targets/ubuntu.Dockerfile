# E2E test target: Ubuntu 24.04 reachable over SSH (exercises the apt driver).
# NOT for production: it exists so CI has a real Linux host to scan.
FROM ubuntu:24.04

# openssh-server: what Patchwright connects to. sudo: Patchwright runs
# privileged commands (apt-get update) with `sudo -n`.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The account Patchwright logs in as. Password "*" means "no password
# works", but unlike "!" it does not lock the account, so key login works.
RUN useradd -m -s /bin/bash patchwright \
 && usermod -p '*' patchwright \
 && echo 'patchwright ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/patchwright \
 && chmod 0440 /etc/sudoers.d/patchwright \
 && rm -f /etc/ssh/ssh_host_*

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
