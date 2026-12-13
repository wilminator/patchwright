# Reboot callback

A reboot job has to know when the server is back. By default Patchwright
asks: it reconnects every few seconds, up to a minute apart, until the server
answers with a newer boot time. That needs nothing on the server, so it is the
right choice for most agentless hosts.

The **reboot callback** is an option for servers where polling is a poor
fit, for example a slow Windows Server 2012 R2 host that spends half an hour
applying updates while it restarts. Patchwright leaves a one-time script on the
server before the reboot. After the restart the script waits until the server
looks idle, reports to Patchwright, and removes itself. It needs no agent, so it
works on every agentless host, including Windows Server 2012 R2.

The callback is **off by default**. Many administrators choose agentless
management precisely to avoid extra software on their servers, so nothing is
placed on a server until an administrator turns the callback on.

## Turning it on

There are two places, and the server's own choice wins.

**For every server**: **Administration > Settings**, tick **Use the reboot
callback on all servers** and press **Save settings**.

![Settings page with the reboot callback box](images/settings.png)

**For one server**: open the server and choose the **Reboot callback** tab. Pick
**On** or **Off** to override the global setting for this server, or **Follow
the global setting**. Only administrators can change it. The text under the
choice says whether a reboot of this server would use the callback right now.

![The Reboot callback tab of a server](images/server-reboot-callback.png)

The same choice is available from the API: `GET` and `PUT
/api/v1/servers/{id}/reboot-callback` with `{"mode": "default"|"on"|"off"}`.

The callback needs one thing: `PATCHWRIGHT_PUBLIC_URL` must be an `https://`
address that the managed server can reach. The tab says "Not available" when it
is not.

## What happens during a reboot

```
Patchwright                                   managed server
-----------                                   --------------
create one-time token (stored hashed)
install the script  ------------------------> scheduled task / systemd unit
reboot              ------------------------> restarts
poll as usual, and also watch for the report  ...
                                              boots, waits until package
                                              managers and Windows servicing
                                              are idle (at most 60 minutes)
          <-------- HTTPS POST: boot time, reboot needed
connect, check the boot time moved, re-scan   removes its task/unit and file
check the script is gone (remove it if not)
invalidate the token
```

1. **Install.** Just before the reboot, over the same SSH or WinRM connection
   the job uses, Patchwright writes the script and registers it to run once at
   the next boot:
   - **Linux**: `/usr/local/lib/patchwright/patchwright-callback-<id>.sh` and a
     one-shot systemd unit `patchwright-callback-<id>.service`, enabled but not
     started. The script is readable by root only. A server without systemd
     cannot take the callback; the job notes this in its log and polls instead.
   - **Windows**: `%ProgramData%\Patchwright\callback-<id>.ps1` (readable by
     SYSTEM and Administrators) and a scheduled task
     `PatchwrightCallback-<id>` that runs at startup as SYSTEM. It uses only
     PowerShell 3 features and `schtasks.exe`, so it runs on Server 2012 R2.
2. **After the restart** the script waits until the machine is quiet: on Linux
   no apt, dpkg, dnf, yum, zypper or rpm process and systemd finished starting;
   on Windows no installer processes and at least three minutes of uptime. It
   gives up waiting after an hour and reports anyway.
3. **Report.** The script sends `{"boot_time": ..., "reboot_needed": ...}` to
   `https://<public URL>/api/v1/callbacks/reboot/<token>`, retrying for up to
   15 minutes if Patchwright is not reachable yet. `reboot_needed` says whether
   the server still wants another restart.
4. **Continue.** The reboot job checks for the report every few seconds. When a
   report with a newer boot time arrives, the job stops waiting and connects
   straight away. It still reads the boot time itself, scans for updates and
   applies the same retries as without the callback: the report only replaces
   the wait. The job log says "callback reports the server is back".
5. **Remove.** The script deletes its task or unit and its own file. After the
   re-scan the job checks that nothing is left, removes any leftovers itself
   and says so in the log ("callback removed itself", or "callback had not
   removed itself; removed by Patchwright").

The finished reboot job records what ended the wait (`signal`: `callback`, `agent`, or absent for plain polling) and the reported `reboot_needed` in its result.

If no report arrives, for example because a firewall blocks the server's
connection to Patchwright, the job simply keeps polling until the reboot
timeout. **A blocked callback never fails a reboot.** The script then removes
itself after its own retries, and a token that was never used expires after two
hours.

## Security

- The token is random, stored only as a hash, valid for one report, tied to one
  server and one reboot job, and expires after two hours. It can do nothing but
  record that one report.
- The endpoint needs no login, because the token is the credential. A wrong,
  used or expired token gets `403`. A boot time later than the server clock is refused.
- The script checks Patchwright's certificate. With the self-signed
  certificate Patchwright generates by default, the script accepts only that
  certificate (Windows) or public key (Linux, `curl --pinnedpubkey`), so no
  trust setup is needed on the server. With a certificate you supply
  (`PATCHWRIGHT_TLS_CERT_FILE`) or install through the certificate endpoint it uses the operating system's trust store, so
  the server must trust that certificate's issuer.
- The token is visible to administrators of that server for the few minutes
  the script exists, and is useless afterwards.

## Agents

A server with an agent does not need the script. When the agent reconnects after
a restart it sends the host's boot time and whether a reboot is still pending,
and the reboot job treats that like the callback report. Agent servers are
therefore picked up as soon as the agent is back, whether or not the callback
is on.

## Servers in clusters and deployments

The callback only shortens the wait for the server to answer. Deployment rules
still apply in full: a node of an HA cluster counts as online only after five
minutes of uptime and a passing validation script, and snapshots, validation and
reboot ordering are unchanged.

## Removing a leftover callback by hand

Normally nothing is left. If a job was cancelled after the script was installed
and the server never started again, remove it:

- Linux, as root: `systemctl disable patchwright-callback-*.service; rm -f
  /etc/systemd/system/patchwright-callback-*.service
  /usr/local/lib/patchwright/patchwright-callback-*.sh; systemctl
  daemon-reload`
- Windows, elevated PowerShell: `schtasks /Delete /TN PatchwrightCallback-<id>
  /F` (list them with `schtasks /Query | findstr Patchwright`), then delete
  `%ProgramData%\Patchwright\callback-<id>.ps1`.
