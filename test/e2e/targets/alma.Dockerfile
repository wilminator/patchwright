# E2E test target: AlmaLinux 9 (a RHEL 9 rebuild) reachable over SSH
# (exercises the dnf driver). NOT for production.
FROM almalinux:9

# openssh-server: what Patchwright connects to. sudo: privileged commands
# run with `sudo -n`. dnf-utils provides needs-restarting, which the scan
# uses to tell whether a reboot is required.
RUN dnf -y install openssh-server sudo dnf-utils \
 && dnf clean all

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
