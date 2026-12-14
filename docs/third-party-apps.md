# Third-party applications and uploaded packages

Two optional features handle software that the OS package manager or
Windows Update does not cover:

1. **App catalog** (`internal/catalog`): detect which version of an
   application (Chrome, Java, 7-Zip...) is installed on each server and
   whether a newer version exists.
2. **Artifacts** (`internal/artifacts`): upload your own update packages
   (MSI, EXE, MSU, .deb, .rpm, scripts) with a version number and deploy
   them to servers.

They work together: an app definition's `artifact_name` can point at an
artifact name, so the UI can offer "deploy the latest uploaded version" next
to an app that is out of date.

---

## 1. App catalog

**Software > Third-party apps** lists every definition, with how it is
detected and where the newest version comes from. A server's
**Third-party apps** tab shows the result of its last check.

![The app definitions list](images/apps.png)

### How a check works

`POST /api/v1/servers/{id}/app-check` (operator) queues an `app_check` job.
The worker:

1. loads every **enabled** definition for the server's OS family
   (the server must have been scanned once so its OS is known),
2. runs each definition's **detection** over the server's transport,
3. for each installed app, looks up the **latest version** (cached),
4. saves one status per installed app (replacing the previous check), and
   shows them at `GET /api/v1/servers/{id}/apps`.

A broken definition is logged in the job output and skipped; it does not
fail the whole check.

### Detection kinds

| `detect_kind` | OS | `detect_target` | How |
|---|---|---|---|
| `registry_display_name` | Windows | Go regex over the program's DisplayName | Reads both the 64-bit and 32-bit `Uninstall` registry keys once per check, returns `DisplayVersion` of the highest matching entry |
| `package_name` | Linux | package name | `dpkg-query` (Debian/Ubuntu) or `rpm -q` (RHEL family, SUSE). Epoch and Debian revision are stripped: `1:1.24.0-2ubuntu7` → `1.24.0` |
| `file_version` | both | file path | Windows: `(Get-Item path).VersionInfo.ProductVersion`, `%ProgramFiles%` style variables allowed. Linux: runs `<path> --version` |
| `command` | both | a script (PowerShell on Windows, sh on Linux) | Whatever it prints |

`version_regex` (optional) extracts the version from the output. If it has a
capture group, group 1 is used: `Terraform v(\d+\.\d+\.\d+)`. Without it,
the first dotted number (`\d+(\.\d+)+`) is taken.

All scripts print their answer between `===PW-BEGIN===` and `===PW-END===`
lines so login banners and other noise are ignored. Windows scripts are
PowerShell 4.0 compatible (Server 2012 R2).

### Latest-version sources

| `latest_kind` | `latest_source` | `latest_expr` |
|---|---|---|
| `github_release` | `owner/repo` | optional regex to pull the version out of the tag, e.g. `^v?(\d+\.\d+\.\d+)` for `v2.47.1.windows.1`. Without it a leading `v` is removed |
| `url_regex` | an http(s) URL | regex; group 1 is the version. The **highest** match on the page wins, so directory listings work |
| `json_path` | an http(s) URL returning JSON | dotted path; numbers index arrays: `versions.0.version` |
| `manual` | — | — (type the version into `latest_manual`) |

Results are cached in Postgres (`app_latest_cache`) for 6 hours, and
failures for 15 minutes; if a lookup fails, the last good version is kept and
the error is shown. `GET /api/v1/apps/{id}/latest?refresh=true` (operator)
skips the cache. Set `GITHUB_TOKEN` to raise GitHub's API limit from 60 to
5000 requests per hour.

### Version comparison

Vendors do not agree on version formats, so the comparison is forgiving:
a leading `v` (or `jdk-`) is ignored, numeric segments compare as numbers
(`1.2.10` > `1.2.9`), missing segments are zero (`24.08` = `24.08.00.0`),
`-beta` / `rc1` style suffixes sort below the release, and other trailing
text (`.windows.1`) is ignored.

### Built-in definitions

Shipped in `internal/catalog/builtins.yaml` and refreshed at every start:
Google Chrome, Mozilla Firefox, 7-Zip, Notepad++, Eclipse Temurin JDK/JRE 21,
PowerShell 7, Git for Windows, OpenSSH (Win32-OpenSSH MSI), VMware Tools,
and the Linux examples Node.js, Terraform and nginx.

They are **best effort**: vendors rename installers and move download pages.
Built-ins can be enabled or disabled but not edited or deleted, because the
next start would overwrite the edit. To change one, disable it and create
your own definition with a different key.

Known limits: Firefox ESR is not matched by the Firefox definition; the
OpenSSH definition covers the MSI install, not the Windows optional
feature (which Windows Update services); Node.js compares against the
newest release, not the newest LTS.

### Adding your own definition (admin)

```http
POST /api/v1/apps
{
  "key": "acme-agent",
  "name": "Acme Agent",
  "os_family": "windows",
  "detect_kind": "registry_display_name",
  "detect_target": "^Acme Agent( \\(x64\\))?$",
  "latest_kind": "url_regex",
  "latest_source": "https://downloads.acme.example/agent/",
  "latest_expr": "acme-agent-(\\d+\\.\\d+\\.\\d+)\\.msi",
  "artifact_name": "acme-agent"
}
```

Definitions are validated on save (regexes compile, URLs are http(s),
registry detection is Windows-only, package detection Linux-only). A
`command` definition runs its script on every matching server, which is why
only admins can create or edit definitions.

### API summary

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/apps` | viewer | `?os_family=&enabled=true` → `{"items": [AppDefinition]}` |
| POST | `/apps` | admin | `AppDefinition` → 201; 409 on duplicate key |
| GET | `/apps/{id}` | viewer | |
| PATCH | `/apps/{id}` | admin | built-ins: only `enabled` |
| DELETE | `/apps/{id}` | admin | 409 for built-ins |
| GET | `/apps/{id}/latest` | viewer | `{"app_id","version","error","fetched_at","cached"}`; `?refresh=true` needs operator |
| GET | `/servers/{id}/apps` | viewer on server | `{"items": [AppStatus]}` |
| POST | `/servers/{id}/app-check` | operator on server | `Job` 202 |

---

## 2. Artifacts (uploaded update packages)

**Software > Artifacts** lists the uploaded packages; **Upload artifact** (admin) asks
for the file, a name and version, the OS and the install command.

![The artifact list](images/artifacts.png)

![The Upload artifact dialog](images/artifact-upload.png)

### Uploading

`POST /api/v1/artifacts` (admin), `multipart/form-data` with fields
`name`, `version`, `os_family` (`linux`/`windows`), `install_command`,
optional `notes`, and the `file`. Put the text fields **before** the file:
then a duplicate `name` + `version` is rejected (409) before the file is
sent. The file is streamed straight to storage while its SHA-256 is
computed; it is never held in memory.

- Versions are immutable: to fix a build, upload a new version.
- Windows updates can also be imported straight from the Microsoft
  Update Catalog (the Patchwright server downloads and verifies them); see
  [Windows update source](windows-update-source.md#manual-injection).
- Size limit: 2 GiB by default (`API.MaxUploadBytes`); over the limit → 413.
- Storage: a local directory, `PATCHWRIGHT_ARTIFACT_DIR`
  (default `/var/lib/patchwright/artifacts`; mount a volume there in
  containers).

`install_command` must contain `{file}`, which is replaced with the quoted
path of the copied file on the server:

| OS | Example |
|---|---|
| Debian/Ubuntu | `dpkg -i {file}` or `apt-get install -y {file}` |
| RHEL family | `dnf install -y {file}` (or `rpm -Uvh {file}`) |
| Script | `sh {file} --quiet` |
| Windows MSI | `msiexec.exe /i {file} /qn /norestart \| Out-Null` |
| Windows EXE | `& {file} /S` (silent switches vary by vendor) |
| Windows MSU | `wusa.exe {file} /quiet /norestart \| Out-Null` |

On Windows, pipe GUI-subsystem programs such as `msiexec` to `Out-Null` so
PowerShell waits for them and sees their exit code. Exit codes 3010 and 1641
("reboot required") count as success.

### Deploying

`POST /api/v1/servers/{id}/deploy-artifact` with `{"artifact_id": 12}`
(operator on that server) queues a `deploy_artifact` job with params
`{"artifact_id", "name", "version"}`. The artifact's OS must match the
server's. The job:

1. creates a staging directory: a new `/tmp/patchwright-<random>` (mode 700) or
   `C:\ProgramData\Patchwright\artifacts\<hash>`,
2. copies the file (keeping its original name),
3. verifies the SHA-256 **on the server** (`sha256sum` / `Get-FileHash`), and
   stops if it differs,
4. runs the install command (Linux: through `sudo -n` when the credential
   uses sudo; Windows: PowerShell),
5. records the deployed version for the server
   (`GET /api/v1/servers/{id}/artifacts`),
6. deletes the staging directory, even on failure.

### API summary

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/artifacts` | viewer | `{"items": [{"name","latest","versions": [Artifact]}]}`, versions newest first |
| POST | `/artifacts` | admin | multipart, see above → `Artifact` 201 |
| GET | `/artifacts/{id}` | viewer | |
| DELETE | `/artifacts/{id}` | admin | 204; deployment records keep the version |
| GET | `/artifacts/{id}/download` | operator | file, supports Range; `X-Checksum-SHA256` header |
| GET | `/servers/{id}/artifacts` | viewer on server | `{"items": [{"server_id","name","artifact_id","version","deployed_at"}]}` |
| POST | `/servers/{id}/deploy-artifact` | operator on server | `Job` 202 |
