# E2E test target: Amazon Linux 2027 (public preview) reachable over SSH
# (exercises the dnf driver on dnf5 and the preview "might work" notice).
# NOT for production.
FROM public.ecr.aws/amazonlinux/amazonlinux:2027

# openssh-server: what Patchwright connects to. sudo: privileged commands
# run with `sudo -n`. shadow-utils provides useradd and usermod;
# dnf5-plugins provides needs-restarting, which the scan uses to tell
# whether a reboot is required.
RUN dnf -y install openssh-server sudo shadow-utils dnf5-plugins \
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
