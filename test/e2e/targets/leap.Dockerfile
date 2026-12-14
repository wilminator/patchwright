# E2E test target: openSUSE Leap 16.0 reachable over SSH (exercises the
# zypper driver). NOT for production.
FROM registry.opensuse.org/opensuse/leap:16.0

# openssh-server: what Patchwright connects to. sudo: privileged commands
# run with `sudo -n`. shadow provides useradd and usermod.
RUN zypper --non-interactive refresh \
 && zypper --non-interactive install --no-recommends openssh-server sudo shadow \
 && zypper clean --all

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
