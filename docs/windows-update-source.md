# Windows update source: WSUS, Microsoft Update, manual injection

Windows servers and clients get updates through the Windows Update Agent
(WUA). Where WUA looks is decided on the machine: a WSUS server set by
Group Policy, or Microsoft's own Windows Update / Microsoft Update
service. Patchwright respects that by default and lets you override it
per server or per group. For a machine that cannot reach any update
service, or to push one specific KB ahead of WSUS, you can pull the update
from the Microsoft Update Catalog onto the Patchwright server and deploy it
as an artifact.

This page covers:

1. [The setting and its values](#the-setting)
2. [How a server's source is resolved](#resolution) (server, groups, device)
3. [What happens on the machine](#on-the-machine)
4. [Manual injection from the Microsoft Update Catalog](#manual-injection)
5. [Troubleshooting](#troubleshooting)

See [decisions.md #2](decisions.md) for why it works this way.

## The setting

| Value | Meaning | Use it when |
|---|---|---|
| `inherit` (default) | No opinion. A server takes its groups' setting; a group with `inherit` has no preference. With nothing set anywhere, the device decides. | Almost always |
| `device` | Whatever the machine is configured for. With a WSUS policy that is WSUS, so only **approved** updates are offered. Without one it is Windows Update, or Microsoft Update if that is registered as the default service. Patchwright changes nothing. | To pin a server to its own configuration even if one of its groups says otherwise |
| `microsoft_update` | Ask Microsoft Update directly, **bypassing WSUS**. Offers Windows plus other Microsoft products (SQL Server, .NET, Office, Exchange CUs...). | WSUS is down, slow to approve, or not in use; servers running Microsoft server products |
| `windows_update` | Ask Windows Update directly, **bypassing WSUS**. Windows only. | Microsoft Update may not be registered on the machine (some hardened builds) |

The setting is on the server page (card *Windows update source*, admins
on that server can change it) and in the **Windows update source** column
of the Groups page (global admins). The card also shows what the last scan
**detected** on the machine: the WSUS server, which service Automatic
Updates uses, whether Microsoft Update is registered, and whether the
policy that blocks internet update locations is set.

Linux servers ignore the setting.

![The Windows update source card on a server page, showing a detected WSUS server](images/server-windows.png)

## Resolution

`model.ResolveUpdateSource` picks the source for every scan and install:

1. A server setting other than `inherit` wins.
2. Otherwise the server's groups decide. Groups set to `inherit` are
   ignored. If the rest agree, that value is used.
3. If groups **disagree**, or none has an opinion, the device decides
   (`device`).

Why fall back to the device when groups disagree? Bypassing WSUS is a
deliberate choice. It should never happen just because of which of two
conflicting groups was read first. Set the server itself to settle it.

Every scan and install job writes the result to its log, for example:

```
Windows update source: microsoft_update (from group sql-servers: microsoft_update)
device update configuration: wsus:http://wsus01.corp.example:8530
```

## On the machine

WUA's searcher has a `ServerSelection` property. Patchwright sets it for the
scan and for the install worker's own search; the updates found are then
downloaded from that same source:

| Source | `ServerSelection` | `ServiceID` |
|---|---|---|
| `device` | 0 `ssDefault` (unchanged: follows policy) | |
| `windows_update` | 2 `ssWindowsUpdate` | |
| `microsoft_update` | 3 `ssOthers` | `7971f918-a847-4430-9279-4a52d1efe18d` (Microsoft Update) |

This only affects Patchwright's own searches and installs. **The machine's
policy is never changed**: Automatic Updates, and anyone running Windows
Update by hand, still use WSUS.

**Microsoft Update registration.** `microsoft_update` needs the Microsoft
Update service registered with WUA. If a scan finds it missing, Patchwright
registers it once, as SYSTEM through a one-shot scheduled task (Windows
refuses the registration from a remote WinRM/SSH session, the same
restriction as installs). It uses `AddService2` with
`asfAllowOnlineRegistration` only, **not** `asfRegisterServiceWithAU`, so
Microsoft Update does not become the default for Automatic Updates. The
install worker, which already runs as SYSTEM, registers it itself if
needed.

**Needs internet access.** Bypassing WSUS means the machine downloads from
Microsoft: it needs outbound HTTPS to `*.update.microsoft.com`,
`*.windowsupdate.com` and `*.delivery.mp.microsoft.com` (directly or
through the machine's WinHTTP proxy).

**Blocked by policy.** The Group Policy *Do not connect to any Windows
Update Internet locations* (`DoNotConnectToWindowsUpdateInternetLocations`
= 1) makes WUA refuse every non-WSUS source. Patchwright detects it during
inventory, shows a warning on the server card when a bypass is selected,
and the scan fails with a WUA error until the policy is removed or the
source is set back to `device`.

## Manual injection

For an air-gapped server, a server whose WSUS has not approved a fix yet,
or a one-off out-of-band update, the Patchwright server can fetch the
update itself from the public [Microsoft Update
Catalog](https://www.catalog.update.microsoft.com) and store it as an
[artifact](third-party-apps.md). The artifact is then deployed like any
uploaded package: the file is copied over SSH/WinRM/agent, its SHA-256 is
checked on the server, and the install command runs.

1. **Software > Artifacts > Import from Microsoft Update Catalog** (global admin).

   ![Searching the Microsoft Update Catalog for a KB number](images/artifact-catalog-search.png)

2. Search for the KB number (the server's *Updates* tab shows it) or title
   words, and choose the row for the right product and architecture. The
   catalog's search is a plain text match across **every** Windows product,
   so a loose term such as a cumulative-update title returns Windows 10 rows
   beside Server 2025 ones. Pick the server in the dialog ("For
   *name*") and rows whose *Products* do not cover its Windows (by scanned
   build) are hidden, or shown dimmed with "other Windows version" when you
   untick the box. Servers that were never scanned, or have an unrecognised
   build, are not filtered.
3. Pick the file if there are several. Check the suggested artifact:
   - **Name**: the KB plus the architecture from the file name, for
     example `KB5048661-x64` (two architectures of one KB are different
     artifacts).
   - **Version**: from the title (`v5.148`, or `2026.12` for a
     "2026-12 Cumulative Update"), otherwise today's date.
   - **Install command**: chosen by file type (below). Edit if needed.
4. **Import**. The download runs in the background on the Patchwright
   server; progress shows under *Microsoft Update Catalog imports*. The
   file is verified against the SHA-256 the catalog publishes (SHA-1 for
   old updates that only have that). A mismatch fails the import and
   nothing is kept.
5. On the server page, *Third-party apps* tab: **Deploy artifact**.

Default install commands (PowerShell; `{file}` is the staged file):

| File | Command | Notes |
|---|---|---|
| `.msu` | Build 22000+ (Windows 11, Server 2025): `dism /online /add-package /packagepath:{file}`. Older: expand the .msu and `dism /add-package` each `.cab`, servicing stack (`SSU-*`) first | `wusa.exe` refuses to run from a remote session, DISM does not. Online `.msu` support in DISM starts at Windows 11 21H2 ([Microsoft docs](https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism-operating-system-package-servicing-command-line-options)) |
| `.cab` | `dism /online /add-package /packagepath:{file} /quiet /norestart` | |
| `.msi` | `msiexec /i {file} /qn /norestart` | |
| `.exe` | `{file} /quiet /norestart` (MSRT, KB890830: `/Q`) | Check the KB article: switches differ between products |

DISM exit code 3010 means "installed, reboot required" and the deploy job
succeeds. Reboot separately (Patchwright never reboots as part of an
install).

**Network.** The Patchwright server (the container running the `server`
role) needs outbound HTTPS to `www.catalog.update.microsoft.com` and
`catalog.s.download.windowsupdate.com` / `*.download.windowsupdate.com`.
Go honors `HTTPS_PROXY` / `NO_PROXY`. Downloads are only accepted from
Microsoft's download hosts, whatever the catalog page says. If you run an
internal mirror of the catalog, point `PATCHWRIGHT_MICROSOFT_CATALOG_URL`
at it; downloads from the mirror's own host are then allowed too.

**API.** Everything above is also available over REST; see
[api.md](api.md#windows-update-source-and-microsoft-update-catalog).

**How it works.** The catalog has no API. `internal/winupdate/mucatalog`
does what the website does: `Search.aspx?q=` returns an HTML table whose
element ids carry each update's GUID, and a POST to `DownloadDialog.aspx`
returns a script that lists the file URLs and hashes. The parsers are
tested against pages saved from the live site; if Microsoft changes the
format, search and import fail with an error rather than guessing.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Scan fails with `0x8024002E` or `0x80240438` after choosing a bypass | *Do not connect to any Windows Update Internet locations* policy, or "Remove access to use all Windows Update features" | Change the policy for that machine, or use `device` |
| `register Microsoft Update: ...` in the scan log | The machine cannot reach Microsoft Update, or a policy blocks service registration | Fix outbound access, or use `windows_update` |
| `0x8024402C`, `0x80072EE2` | No route/proxy to Microsoft | Allow the hosts above, or configure the WinHTTP proxy (`netsh winhttp set proxy`) |
| Catalog search answers 502 "Microsoft Update Catalog: ..." | The Patchwright server cannot reach the catalog | Allow outbound HTTPS from the server container; set `HTTPS_PROXY` |
| Catalog search finds nothing for a KB | Microsoft removes superseded or pulled updates from the catalog | Search for the newer KB that supersedes it |
| Import fails "does not match the catalog's hash" | Corrupted or intercepted download (TLS-inspecting proxy rewriting files?) | Retry; check the proxy. Nothing was stored |
| Deploy of an `.msu` fails with DISM `0x800f081e` | The package does not apply to this OS/build | Choose the catalog row for the server's exact product and architecture |
| Deploy fails `0x800f0823` on Server 2016/2019 | A newer servicing stack update must be installed first | Import and deploy the SSU KB first |
