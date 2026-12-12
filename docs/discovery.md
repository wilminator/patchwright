# Discover apps that no installer or package manager owns

Some software never goes through an installer: a JDK unzipped into
`/opt`, a portable PuTTY on a file server, a log4j jar copied next to an
application, an `openssl` that a product ships in its own folder. Package
managers and the Windows installer database do not list them, so the usual
inventory misses them, and so does a CVE review built on that inventory.

**Discover apps** walks the file systems of the servers you choose, looks
for files from a catalog of programs and libraries that are often behind
CVEs, reads their version, and records where they are and whether anything
manages them.

Discovery only reports. Patchwright does not update, remove or otherwise
manage what it finds. (For apps that an installer or package manager does
own, see [Third-party apps](third-party-apps.md).)

1. [Scan servers](#scan-servers)
2. [Read the findings](#read-the-findings)
3. [What a scan does on a server](#what-a-scan-does-on-a-server)
4. [The catalog](#the-catalog)
5. [Add your own definition](#add-your-own-definition)
6. [CVE feed](#cve-feed)
7. [Limits](#limits)
8. [API](#api)

## Scan servers

Open **Software > Discover apps**.

![The Discover apps page](images/discovery.png)

1. In **Look for**, select what you want to find. Ctrl/Cmd-click picks
   several, Shift-click picks a range.
2. In **On groups** and **On servers**, select where to look. Groups and
   servers are combined, and a server in both is scanned once.
3. Open **Scan limits and folders** to change the folders, exclusions and
   limits for this scan (see [Limits](#limits)). The values shown are the
   defaults. An admin can **Save as the default for new scans**.
4. Click **Start scan**. One job per server is queued; the links under the
   button open them. Servers that cannot be scanned (you lack the operator
   role on them, their OS is not known yet, another job is running, or none
   of the chosen items exist for their OS) are listed with the reason.

Operators can scan servers they have the operator role on, through a group
or globally.

## Read the findings

**Reports > Discovered apps** lists every file found. It can be filtered by
group, server, OS, text, and **Managed by**. Choose *Nothing (not managed)*
to see only what was put there by hand.

![Discovered apps that nothing manages](images/report-discovered-apps.png)

| Column | Meaning |
|---|---|
| Found | The catalog entry that matched, for example *Java (JRE/JDK)* |
| Path | Where the file is |
| Version | What the catalog entry's version methods found; empty when none worked |
| Managed by | `nothing`, or the owner: `dpkg` / `rpm` (package name), `installer` (the Windows program that registered the folder), `os` (inside the Windows folder), `snap`, `flatpak` |
| SHA-256 | Fingerprint of the file, to tell copies apart or check against a known list |
| Modified | The file's modification time |
| Last seen | When a scan last found it |

The **Version summary** tab counts each program and version across servers.
Both reports can be downloaded as CSV.

A server's **Discovered apps** tab shows the same findings for one server
and when it was last scanned.

![Discovered apps on one server](images/server-discovered-apps.png)

A finding stays until a complete scan of that server, looking for that
entry, no longer finds the file. A scan that stopped at its time limit or
file limit is marked **incomplete** and keeps older findings, because it may
simply not have reached them.

## What a scan does on a server

A scan runs over the server's usual transport (SSH, WinRM, RPC or the
agent). Nothing is installed.

1. **Walk.** One script walks the folders with the depth, time and file
   limits, and prints the files whose names match the chosen entries.
   - Linux: `find`, run with `sudo` when the credential uses it, at low
     priority, with `timeout`. Network file systems (NFS, SMB, sshfs, ...)
     are skipped unless you enable them. `/proc`, `/sys`, `/dev`, `/run`,
     snap and container storage are skipped by default.
   - Windows: a PowerShell 4 walk of the fixed drives. Junctions and
     symbolic links are never followed. `WinSxS`, `Installer`, `servicing`
     and similar stores are skipped by default.
2. **Inspect.** A second script reads, for each file found: SHA-256, size,
   modification time, who owns it, and whatever the entry's version methods
   need.
3. **Decide.** The Patchwright server applies the entries' patterns to the
   evidence, stores the findings and writes a summary in the job log.

### Who owns a file

- Linux asks `dpkg -S` and `rpm -qf` (on the file's real path, so
  `/usr/bin/java` links resolve). Files under `/snap` and
  `/var/lib/flatpak` are marked `snap` and `flatpak`.
- Windows compares the path with the *Install location* that programs
  registered in the Uninstall registry keys (both 32 and 64 bit), and marks
  files inside the Windows folder `os`. A program that installs with an
  installer but registers no install location shows as `nothing`.

### Running programs to read their version

Several entries read the version by running the program (`java -version`).
A program that was dropped into a folder by someone else must not run with
the scan's privileges, so by default **only files owned by root (Linux) or
Administrators, SYSTEM or TrustedInstaller (Windows), and not writable by
group or others**, are run. Other files fall back to the methods that only
read: a release file, the Windows file version, a jar manifest, text inside
the file, the file name. Each run is limited to 10 seconds and 4 KB of
output.

In **Scan limits and folders**, *Running programs* can be set to *Never run
anything*, or to *Any file found* (not recommended on servers where
untrusted users can write files).

## The catalog

![What can be found](images/discovery.png)

The table at the bottom of the page lists what can be found. Patchwright
ships entries for:

| Kind | Entries |
|---|---|
| Runtimes | Java (java, javaw), Python, Node.js, .NET (dotnet), PHP |
| Servers | Apache Tomcat, Apache HTTP Server, nginx |
| Java libraries | log4j-core 2.x, Log4j 1.x, Spring (spring-core), Struts 2, Commons Text, Jackson databind, SnakeYAML |
| Crypto and network | OpenSSL command line, OpenSSL libraries, curl, libcurl, Git, OpenSSH client, PuTTY, WinSCP, FileZilla, Wireshark |
| Other tools | 7-Zip, WinRAR, Notepad++, VLC, FFmpeg, SQLite |

Built-in entries can be switched off by an admin (**Disable**) but not
edited or deleted; they are refreshed at every start. To change one,
disable it and add your own. Entries that you disable do not appear in the
**Look for** list.

Entries match only files with the listed **file names**, and only regular
files. A symbolic link such as `/usr/bin/java` is not reported; the real
file it points to is.

Jars that are *bundled inside* another jar (a "fat" or "shaded" jar) are
not found: only a jar file whose own name matches, for example
`log4j-core-2.14.1.jar`.

## Add your own definition

Admins click **Add definition**.

![The Add definition dialog](images/discovery-add-definition.png)

| Field | Meaning |
|---|---|
| Name, Key, Category | Display name, a short unique key (lowercase letters, digits, dashes), and a heading for the list |
| Servers | Linux, Windows, or both |
| File names to look for | One per line; `*` and `?` are wildcards; file names only, never folders. Windows names ignore case |
| Description | A tooltip in the catalog |

**How to read the version.** A list of methods, tried from the top; the
first one that produces a version wins. A method without a version pattern
takes the first dotted number it sees.

| Method | Argument | Version pattern applies to |
|---|---|---|
| Release file next to the program | Relative paths separated by `\|`, for example `../release\|../../release`, looked up from the file's folder; the first that exists is read | The text of the file, for example `JAVA_VERSION="([^"]+)"` |
| Windows file version | `ProductVersion` (default) or `FileVersion` | `ProductVersion=...` and `FileVersion=...` lines |
| Run the program | The program's arguments, for example `--version`. Letters, digits and `. _ = : / + , -` only. Subject to the *Running programs* setting | Whatever the program prints (stdout and stderr) |
| Jar manifest | The attribute name, default `Implementation-Version` | The manifest text; without a pattern the attribute is read |
| Text inside the file | not used | The pattern is run **on the server** by `grep -E` (Linux) or .NET (Windows) over the file, and again by Patchwright on the matches. Write it in the common subset: use `[0-9]` rather than `\d`, no `\w`, `\s`, `\b`, `(?...)` or lazy quantifiers. Files over 256 MB (Linux) or 64 MB (Windows) are skipped |
| File name | not used | The real file name, for example `log4j-core-(\d+(?:\.\d+)+)\.jar` |

Patterns are Go regular expressions (RE2). If a pattern has a group, group 1
is the version.

Definitions are checked when they are saved: bad patterns, folders in file
names, absolute release-file paths (`/etc/...`) and arguments with shell
characters are refused.

## CVE feed

The **Vulnerability data** panel on the Discover apps page keeps a local
copy of two public feeds and uses it two ways: it flags discovered
versions that known CVEs affect, and it suggests programs you may want to
hunt for.

![Vulnerability data and programs to hunt for](images/discovery-cve-feed.png)

| Feed | What is stored |
|---|---|
| CISA Known Exploited Vulnerabilities | Every entry, marked as known exploited |
| NVD (API 2.0) | For each CPE name (`vendor:product`) on an enabled definition, the CVEs with a CVSS score of 7.0 or higher and their affected version ranges |

**Download now** (admin) fetches both. NVD allows about five requests per
30 seconds without an API key and fifty with one; set
[`PATCHWRIGHT_NVD_API_KEY`](deployment/configuration.md#settings)
to shorten the download. A download of a large catalog without a key takes a
few minutes and runs in the background; the panel shows when it finishes or
why it failed.

**Offline or air-gapped.** On a machine with internet access, download the
files, copy them across and use **Import a downloaded file** (or `POST
/discovery/cve/import`). Import the KEV file and one NVD file per program,
in any order:

```sh
curl -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -o log4j.json -H "apiKey: $KEY" \
  'https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache:log4j&resultsPerPage=2000'
```

The file kind (NVD or KEV) is detected from its contents.

**Flags on findings.** The Discovered apps reports gain the columns CVEs,
Highest CVSS and Known exploited, and a *Known CVEs* filter. A finding
counts a CVE when its version lies in a range the CVE lists (or equals a
listed version). Oracle `1.8.0_292` and `1.8.0.292` compare as equal. A
finding whose version could not be read never matches. Treat the flag as
advisory: vendors backport fixes without changing the version, and a
version range is not proof that the code path is reachable. Confirm against
the vendor advisory.

**Programs to hunt for.** The table lists products in the feed that no
definition covers, from CVEs published in the last two years with CVSS 7.0
or higher, known-exploited ones first. **Create definition** opens the
Add definition dialog with the name, key and CPE filled in; you still add
the file names and how to read the version.

Each definition has an optional list of CPE names (`vendor:product`, as NVD
names them) that links it to the feed. Built-in definitions already carry
theirs.

## Limits

All limits are set per scan, with defaults an admin can change.

| Setting | Default | Meaning |
|---|---|---|
| Linux / Windows folders to search | `/`; every fixed drive | Where the walk starts. A folder that does not exist is skipped and noted in the job log |
| Folders to skip | See [What a scan does](#what-a-scan-does-on-a-server) | The folder and everything below it |
| Folder depth | 12 | Folders below a search folder |
| Time limit per server | 600 s | The walk stops here and the scan is marked incomplete |
| Most files per server | 5000 | Files that match a name; the scan is marked incomplete beyond it |
| Running programs | Only trusted files | See [above](#running-programs-to-read-their-version) |
| Network file systems | Skipped | NFS, SMB, sshfs and similar on Linux; network drives on Windows. Explicit folders (a UNC path) are always walked |

## API

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/discovery/definitions` | viewer | `?os_family=&enabled=true` → `{"items": [Definition]}`; `os_family` also matches `any` |
| POST | `/discovery/definitions` | admin | `Definition` → 201; 409 on a duplicate key |
| GET, PATCH, DELETE | `/discovery/definitions/{id}` | viewer, admin, admin | Built-ins: only `enabled` can change; deleting one gives 409 |
| GET | `/discovery/defaults` | viewer | The scan options a new scan starts from |
| PUT | `/discovery/defaults` | admin | Saves them |
| POST | `/discovery/scans` | operator | `{"definition_ids", "server_ids", "group_ids", "options"}` → 202 `{"jobs": [...], "skipped": [...]}`; `options` omitted means the defaults |
| GET | `/discovery/cve/status` | viewer | Last download times, counts, last error, `running` |
| POST | `/discovery/cve/sync` | admin | Starts the download → 202; 409 while one runs |
| POST | `/discovery/cve/import` | admin | The raw body is an NVD or KEV JSON file; `?min_cvss=` (default 7.0); returns what was stored |
| GET | `/discovery/cve/suggestions` | viewer | `?years=2&min_cvss=7` → `{"items": [{"product", "cves", "max_cvss", "kev", "latest", "examples"}]}` |
| GET | `/discovery/cve` | viewer | `?definition_id=&version=` → the CVEs that affect that version |
| GET | `/servers/{id}/discovery` | viewer on server | `{"items": [...], "last_scan": {...}}` |
| GET | `/reports/discovery` | viewer | Filters `server_id, group_id, definition_id, os_family, q, managed` (`none`, `managed` or an owner such as `dpkg`); `format=csv` |
| GET | `/reports/discovery/summary` | viewer | Same filters; one row per program and version |

A `Definition` is `{"key", "name", "os_family": "linux|windows|any",
"category", "description", "patterns": [...], "cpes": ["vendor:product"], "version_methods":
[{"kind", "arg", "regex"}]}` with kinds `release_file`, `file_version`,
`command`, `jar_manifest`, `binary_strings` and `filename`. Scan options:
`roots_linux`, `roots_windows`, `excludes_linux`, `excludes_windows`,
`max_depth`, `time_limit_sec`, `max_files`, `include_network`,
`run_binaries` (`trusted`, `never`, `always`). The job kind is
`discovery_scan`.
