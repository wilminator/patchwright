# Error bundles

An error bundle is what you need to find out why a job failed: one zip file
per failed or incomplete job, with the job's log, the error, facts about the
server and its operating system, and the server's own recent warnings and
errors. Passwords, keys and tokens are removed.

## What is in a bundle

| File | Contents |
|---|---|
| `manifest.json` | Job id, kind, status, server, error, Patchwright version, list of files, notes about anything missing |
| `job.json` | The job record: parameters, result, times, who asked |
| `output.log` | The whole job log |
| `server.json` | Name, address, transports, operating system, driver, groups (no credentials) |
| `environment.json` | Patchwright version and the transport used for the log capture |
| `events.txt` | Linux: journal warnings and errors of the last 3 hours, tails of the package manager logs (dpkg, apt, dnf, yum, zypper), uptime and disk space. Windows: critical, error and warning events of the System, Application, Setup and Windows Update client logs for the last 3 hours, last boot time |

Secrets are removed by pattern: private key blocks, `password=`, `token:`
and similar settings, bearer values, passwords in URLs, PowerShell secret
strings and cloud access keys show as `[REDACTED]`. Read a bundle before you
send it outside your organization: a pattern cannot know every secret.

## Download from the web UI

Open the failed job (Jobs, then the job). **Download error bundle** gives the
bundle with the logs captured when the job failed. **Download with fresh
server logs** reads the server's logs again first, for a post-mortem done
later. You need the operator role on the job's server.

![A failed job with the download buttons](images/job-error-bundle.png)

## When the server's logs are read

When a job ends failed or incomplete, Patchwright connects to the server once
more and stores the recent warnings and errors with the job. If the server
cannot be reached, the bundle says so in `manifest.json`. Administrators
control this in **Settings, Error bundles**, while Patchwright is running:

![Error bundle settings](images/settings-error-bundles.png)

- **Read the server's event logs when a job fails**: on by default. Off
  means servers are never contacted after a failure; bundles still hold the
  job log and error.
- **Keep error bundles for (days)**: 30 by default, 0 keeps them forever.
  Older bundles cannot be listed or downloaded and their captured logs are
  deleted.

## API tokens

A program needs an API token. Open **API tokens** in the menu, give the token
a name and an expiry (90 days by default, at most 365) and choose **Create
token**. Copy the token at once: it is shown only then.

![The API tokens page after creating a token](images/api-tokens.png)

A token acts as your user, so it reaches only the servers you can operate. It
may only list and download error bundles. **Revoke** stops it immediately.

## The API

```sh
curl -H "Authorization: Bearer $TOKEN" "https://patchwright.example:8444/api/v1/error-bundles?since=2026-12-13T00:00:00Z"
curl -H "Authorization: Bearer $TOKEN" -o job-42.zip "https://patchwright.example:8444/api/v1/error-bundles/42"
```

Details are in [api.md](api.md#error-bundles-and-api-tokens).

## patchwright-forensics

`patchwright-forensics` is a single executable for Linux and Windows that
lists and downloads bundles and summarises them. It is built with
`go build ./cmd/patchwright-forensics` (or `make forensics`, which writes
`bin/patchwright-forensics`).

Tell it where Patchwright is with environment variables or flags:

| Setting | Flag |
|---|---|
| `PATCHWRIGHT_URL` | `--url` |
| `PATCHWRIGHT_TOKEN` | `--token` |
| `PATCHWRIGHT_CA_FILE` (PEM of the CA that signed the web certificate) | `--ca-file` |
| `PATCHWRIGHT_INSECURE=1` (lab with a self-signed certificate only) | `--insecure` |

| Command | What it does |
|---|---|
| `list [--since T] [--server ID]` | One line per failed job: job id, finish time, status, kind, server, error |
| `fetch [-o DIR] [--refresh] JOB_ID...` | Downloads the named bundles to `DIR/patchwright-job-ID.zip` |
| `fetch-new -o DIR [--since T]` | Downloads every listed bundle not yet in `DIR`; prints the new files. Run it after every test run |
| `analyze FILE.zip...` | Prints a post-mortem: the error, findings for known causes (full disk, DNS, locks, permissions, Windows Update and servicing error codes, repository signatures, reboot timeouts), the last log lines, and the error lines from the job log and the server's event log |

`analyze` works offline on any bundle file. Exit status is 0 on success and 1
on an error.
