# Ready-made host checks: drain, validate, resume

Scripts that check a server comes back healthy after a reboot. Add them
under **Validation scripts** in Patchwright and pick them in a group or a
deployment plan. See [Ready-made host checks](../../docs/deployments.md#ready-made-host-checks).

| Script | Shell | Use it as |
|---|---|---|
| `linux-drain.sh` | POSIX sh | the group's **drain** script |
| `linux-validate.sh` | POSIX sh | a **validation** script (plan or group) |
| `linux-resume.sh` | POSIX sh | the group's **resume** script |
| `linux-expect.sh` | POSIX sh | a **validation** script (plan or group) |
| `windows-drain.ps1` | PowerShell | the group's **drain** script |
| `windows-validate.ps1` | PowerShell | a **validation** script (plan or group) |
| `windows-resume.ps1` | PowerShell | the group's **resume** script |
| `windows-expect.ps1` | PowerShell | a **validation** script (plan or group) |

What they check:

- **Drain** records the running services and the listening TCP ports (fixed
  ports only; ports from the dynamic range change at every start). It then
  runs the optional drain command set at the top of the script.
- **Validate** waits up to 5 minutes (Linux) or 10 minutes (Windows) until:
  - Linux: systemd has finished booting and no unit failed that had not
    already failed before the reboot;
  - Windows: every Automatic service runs, except services that stopped
    cleanly on purpose (exit code 0) or had already failed before the reboot;
  - every service recorded by drain runs again (on Windows: every one set to
    Automatic), and every recorded port listens again.

  Without a recording from drain, only the systemd or Automatic-service check
  runs.
- **Expect** checks a list you write at the top of the script: services that
  must be running and ports that must be listening (TCP, or `udp/53` for
  UDP). It waits up to 5 minutes (Linux) or 10 minutes (Windows) and needs no
  drain step, so it suits single servers too.
- **Resume** runs the optional resume command, then sets the recording aside
  (as `*.prev`) so a later run never compares against an old one.

Settings are the lines at the top of each script: the drain and resume
commands, how long validation waits, and services or ports to ignore. Give
each validation script a Patchwright timeout longer than its wait.

The recording is kept in `/var/tmp/patchwright-host-checks-<user>` on Linux
and `C:\ProgramData\Patchwright\host-checks` on Windows.
