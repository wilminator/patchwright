# Direct updates and CVEs

Patchwright can find updates for Ubuntu, AlmaLinux, Rocky Linux and Windows
servers, and known vulnerabilities for the Linux ones, without asking the
server's own updater. For Linux it reads the public package repository and
security advisories itself; for Windows it uses Microsoft's offline scan package. The OS updater stays the normal
way to patch; this is for seeing what is available when the server's
updater is broken, has no internet access, or you want a second opinion.

1. [Add a repository](#add-a-repository)
2. [Import security advisories](#import-security-advisories)
3. [Read a server's results](#read-a-servers-results)
4. [Install updates from Patchwright](#install-updates-from-patchwright)
5. [Windows offline scan](#windows-offline-scan)
6. [What is checked](#what-is-checked)
7. [API](#api)

## Add a repository

Open **Software > Repositories**.

![The Repositories page](images/repositories.png)

1. Under **Add an Ubuntu repository**, check the values. The defaults describe
   Ubuntu 24.04's security updates. Change **Suite** (for example
   `jammy-security` for 22.04), **Components**, **Architecture** and
   **Ubuntu release** for other releases, or **Mirror URL** to use your own
   mirror.
2. Click **Add source**. An admin can add and remove sources.
3. Click **Sync now** to fetch it at once. Every enabled source also syncs
   every night. **Packages** shows how many package versions the signed
   index lists, and **Last sync** shows when it last worked or why it
   failed. A failed sync keeps the previous list.

A source serves the servers whose Ubuntu release matches its **Ubuntu
release**.

### AlmaLinux and Rocky Linux

Under **Add an AlmaLinux or Rocky Linux repository**, enter the repository's
directory (the one that contains `repodata`), choose the distribution and its
major release, and paste the vendor's public signing key (the armored
`-----BEGIN PGP PUBLIC KEY BLOCK-----` text from the vendor's website).
Patchwright does not ship these keys: it only trusts a repository index that
the key you paste has signed. Add one source for each repository you want
(for example BaseOS and AppStream). The repository must publish
`repodata/repomd.xml.asc`.

## Import security advisories

Under **Security advisories (CVEs)**, click **Import advisories for Ubuntu
24.04** (the release in the form above); for AlmaLinux or Rocky Linux use
**Import advisories for AlmaLinux:9** (or the release in the RPM form). Ubuntu's advisories, which say which
package version fixed which CVE, are downloaded from the public OSV export.
The table shows how many fixes are known for each release and when they were
imported. The export is large (hundreds of MB), so the import runs in the
background, and only fixes for packages installed on your servers are kept.
Import again after adding servers with software that was not installed before.

### Nightly refresh

Once you have imported a kind of data, Patchwright refreshes it every night
by itself: each imported advisory release, the Exploit-DB index, and the last
three months of Microsoft CVE data. Data you never imported is never
downloaded, so an installation that does not want these feeds, or has no
internet access, makes no outside requests. The refresh also picks up
packages of servers added since the last import. A refresh skips data
imported in the last day, so restarting Patchwright does not repeat the large
downloads. A failed refresh keeps the old data and shows its error in the
table.

**Update the public exploit index** downloads Exploit-DB's index of public
exploits, which flags CVEs that have ready-made attack code. It is an extra
hint: an exploit's entry names a CVE, but not every CVE has one.

## Read a server's results

Open a Linux server and choose the **Direct updates and CVEs** tab.

![A server's Direct updates and CVEs tab](images/server-direct-updates.png)

- **Updates in the vendor repository** lists installed packages for which a
  newer version exists in the server's repository sources.
- **CVEs affecting installed packages** lists each CVE whose fixing version
  is newer than the installed one, with its CVSS score, the package, the
  version that fixes it, and the Ubuntu advisory. Hover a row for the CVE's
  description. A red **public exploit** badge links to a public exploit in
  [Exploit-DB](https://www.exploit-db.com/) when one names the CVE. Scores are fetched from the public CVE records the first
  time a CVE appears; reload the tab if a score shows `…`.

Results come from the server's last scan of installed packages, so scan the
server first. Servers whose OS has no repository source or advisories get
empty tables.

## Install updates from Patchwright

Operators on a server can install what the tab lists without the server
downloading anything itself:

1. Tick the packages under **Updates in the vendor repository**.
2. Click **Install N selected from Patchwright** (N is the number ticked).

Patchwright downloads the files from the vendor's mirror, checks each against
the signed index, keeps a copy in the [patch cache](baselines.md#staging-and-the-patch-cache),
copies them to the server and installs them with the server's package
manager (`dpkg`/`apt` on the local files). It opens the new install job. The
server needs no internet access, but its own repositories are still used to
satisfy dependencies. Delivered files stay in the patch cache until **Clean
up unused files** removes them.

## Windows offline scan

On a Windows server the tab is called **Offline scan**.

![A Windows server's Offline scan tab](images/server-offline-scan.png)

Click **Scan with the offline package** (an operator on the server can).
Patchwright downloads Microsoft's `wsusscn2.cab` once (and again when its
copy is a day old), copies it to the server, and starts a job. On the server
the Windows Update Agent checks itself against the package, which holds
Microsoft's update metadata, so no WSUS, Windows Update or Microsoft Update
service is contacted. The table lists the updates the package says are
missing, with their KB numbers and severity.

If Microsoft's CVE data has been imported (**Update Microsoft CVE data** on
the Repositories page), each update shows how many CVEs it fixes, and an
**exploited** badge when Microsoft reports any of them as exploited. Hover
the count to list the CVEs.

The server refuses the package unless Microsoft's signature on it is valid.
The package is several hundred MB, so the first scan of a server takes a
while. It is kept under `PATCHWRIGHT_ARTIFACT_DIR/scan-packages`.
Installing still goes through one of the [update sources](windows-update-source.md),
or an update downloaded from the [Microsoft Update Catalog](windows-update-source.md).

## What has not been proven yet

These parts are built from vendors' documented formats and checked with real
sample data and generated test keys, but have not run against the real thing:

- **Windows offline scan**: not yet run on a real Windows server. The
  scan script, the copy of the Microsoft scan package (several hundred MB)
  over WinRM, and the scan job are untested there.
- **Installing from AlmaLinux and Rocky Linux repositories**: the live-data
  check reads the real AlmaLinux 9 and Rocky Linux 9 BaseOS repositories
  (signature, index and one package verified), but no `.rpm` pushed by
  Patchwright has been installed on a real server yet.

## What is checked

- The repository's `InRelease` file must carry a valid signature from the
  built-in Ubuntu archive signing key. Each package index must match the
  size and SHA-256 in that signed file. A source that fails these checks is
  not stored.
- An rpm repository's `repomd.xml` must carry a valid detached signature from
  the key you supplied, and its package index must match the size and SHA-256
  in `repomd.xml`. Each downloaded package must match the size and SHA-256 in
  that index.
- Versions are compared with the same rules as `dpkg` (Ubuntu) or `rpm`.
- CVE matching uses Ubuntu's advisories per release and per binary package,
  so it names the packages you have installed, not source packages.
  AlmaLinux and Rocky Linux advisories name the rpm package directly.

## API

| Method and path | Role | What it does |
|---|---|---|
| `GET /api/v1/repo-sources` | viewer | List sources with sync status |
| `POST /api/v1/repo-sources` | admin | Add a source |
| `DELETE /api/v1/repo-sources/{id}` | admin | Remove a source and its package list |
| `POST /api/v1/repo-sources/{id}/sync` | admin | Sync now (in the background) |
| `GET /api/v1/servers/{id}/repo-updates` | viewer | Updates found in the repository sources |
| `POST /api/v1/servers/{id}/repo-updates/install` | operator | Download, verify, cache and install the named packages: `{"packages": ["openssl"]}` |
| `GET /api/v1/servers/{id}/direct-scan` | viewer | Newest direct scan result |
| `POST /api/v1/servers/{id}/direct-scan` | operator | Queue a direct scan job (Windows offline scan, or a refresh of the repository comparison) |
| `GET /api/v1/servers/{id}/cves` | viewer | CVEs affecting installed packages |
| `GET /api/v1/cve-sync` | viewer | Advisory import status |
| `POST /api/v1/cve-sync` | admin | Import data: `{"ecosystems": ["Ubuntu:24.04:LTS"], "exploit_db": true, "msrc_months": 12}` (any part) |
