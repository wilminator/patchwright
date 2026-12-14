# Contributing and releases

Patchwright uses two long-lived branches.

| Branch | What it holds | Image tags it publishes |
|---|---|---|
| `staging` | Every merged change. Where all work lands first. | `:staging` and `:sha-xxxxxxx`, agents **not signed** |
| `main` | Released code only. | `:main` and `:sha-xxxxxxx`, agents **signed**; `v*` tags add `:1.2.3`, `:1.2`, `:1` |

`main` is the production line: only the signed builds from `main` and
`v*` tags are trusted by agents (see [Agent](agent.md)). Run `staging`
images in a test environment, never against production machines.

## Making a change

1. Branch from `staging`: `git fetch origin staging && git checkout -b my-change origin/staging`.
2. Test locally (`go vet ./... && go test ./...`, `cd web && npm test`).
3. Open **one** pull request into `staging`. It runs the full CI
   (Go tests, web, docs checks, the Docker end-to-end test).
4. Merge when CI is green. The branch is deleted automatically.

Pull requests go to `staging`, not `main`.

## Releasing

1. Cut a dated branch from staging:
   `git fetch origin && git checkout -B release/2026-12-20 origin/staging && git push -u origin release/2026-12-20`
2. Open a pull request from `release/<date>` into `main`. CI runs again.
3. Merge it with a **merge commit** (not squash or rebase), so `staging`
   can take `main` back without conflicts.
4. Merge `main` back into `staging`: `git checkout staging && git merge origin/main && git push origin staging`.
5. Tag the release (`v1.2.3`) on `main` to publish the versioned images.

The `release/<date>` branch is deleted when merged; never reuse it.
Never use the long-lived `staging` branch itself as a pull request head into
`main`, because deleting merged branches would remove it.
