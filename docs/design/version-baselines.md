# Version baselines, holds and promotion (design draft)

Status: draft for Mike's review, 2026-12-12. Nothing built.

## 1. One concept, not layers

A **baseline** is a named list of version rules with numbered revisions.
Revisions are immutable; editing saves revision n+1. There is no separate
"track" object: a baseline's name *is* the moving target. A server or group
assigned to "web-prod" follows its newest revision; an assignment can
optionally be pinned to one revision.

Each baseline has a **kind**:

| Kind | Entries | Meaning |
|---|---|---|
| Standard | exact versions (pkg+arch+version, KB, artifact version, releasever) | install exactly these |
| Minimum | floors (pkg >= version, KB or its supersessor) | never below this |
| Do not install | version globs/ranges, KBs, releases | never let these in; alert if present |

Holds are not a fourth object: a hold is a Do-not-move entry kept on the
server/group page ("keep nginx at 1.24.*") and also applies the OS-native lock.

**Precedence:** Do-not-install > Minimum > Hold > Standard.
- Deny always wins. Minimum resolves to the lowest non-denied version >= floor.
- Minimum lifts a hold for that package, installs, then re-holds at the new
  version, and alerts.
- A hold beats a Standard baseline: the item is skipped and flagged
  "behind baseline: held by <rule>".

## 2. Assignment, edited from both sides

One table: (baseline, target group or server, pinned revision or "follow").

- **Patching > Baselines > <baseline> > Assigned to**: add/remove groups and servers.
- **Server or group settings > Baselines**: add/remove baselines.

Both write the same rows. Effective baselines on a server (from its own
assignments plus its groups') are shown on the server page with the precedence
result per package, so "why is this held back" is answerable in one place.

## 3. Where baselines come from

1. **From a deployment**: after a successful run, *Save as baseline* (changed
   set plus pulled-in dependencies) or *Save as new revision of <existing>*.
2. **Capture** servers/groups as they are now.
3. **Resolve a rule** ("latest", "GA", "security only", specific version) against
   the target's repos at that moment; the result is frozen into exact versions.
4. **Hand edit / import** (CSV or JSON); the **screening utility** takes hosts or
   baselines and proposes one Minimum baseline (highest version per package
   across the set plus a report of hosts that fall short).

Baselines are scoped by OS family and release. A group of mixed OSes applies
the baseline where it fits and reports "not applicable" elsewhere.

**Auto-publish:** a baseline can name a **source group** (the test group). A
successful deployment on that group publishes a new revision automatically; a
per-baseline switch requires approval first. Publishing triggers staging.

## 4. Applying (installs only through plans)

A deployment plan step "apply baselines" resolves each target's effective
baselines and **pins** the current revisions when the run starts (same pattern
as validation script versions). Waves, snapshots, HA/dependency rules, windows
and validation work unchanged. Update-everything plans become an explicit list
minus denied versions. Preflight per server checks that every version is
obtainable (repo or cache), is not denied, and has disk space; it fails with
reasons before anything changes. Never downgrade by default.

## 5. Staging and the patch cache

- **Stage job** (new job kind): download only, install nothing (apt
  `--download-only`, dnf/yum `--downloadonly`, zypper `--download-only`,
  Windows download-only through the Update Session). Runs on assigned servers when
  a revision publishes. Shows "staged 211/214" per server.
- **Patch cache**: every package a revision references is kept by Patchwright
  (built on `internal/artifacts`): signature/checksum verified, stored once,
  deleted only when no revision references it, with retention and disk quota.
  Captured from the test hosts' package caches (or downloaded from vendor repos).
- **Per-baseline setting:** "repos first, cache as fallback" (default) or
  "always from cache". Files are pushed over the existing transport and
  installed from a local path. Serving the cache as a repo is a later option.

## 6. Native enforcement and alerts

- Holds always set the OS-native lock (apt-mark hold, versionlock, zypper
  addlock, hidden KB). Do-not-install native blocks (apt pin -1, versionlock
  exclude, zypper lock, hidden KB) are opt-in per baseline.
- Alerts: denied version installed; floor not met (version gone, unsupported
  OS, install failed); minimum lifted a hold; staged files missing at install.
- Linux releases (AL2023 releasever, RHEL minor release) reuse the release gate
  (`osdriver.CheckRelease`, `InstallParams.new_release`, `WithReleasever`): a
  Standard entry of type "release" pins it; moving release stays opt-in.
- Windows: KB entry means "this KB or anything superseding it"; Catalog import
  is the manual path when the update source has dropped it.

## 7. UI sketch

```
Patching > Baselines                                   [ New baseline ]
 Name          Kind      Rev  Source       Assigned        Status
 web-prod      Standard   7   web-test     web-prod-grp    staged 12/12
 min-openssl   Minimum    2   (hand)       all-prod        1 host below floor
 bad-nginx     Do not     1   (hand)       all-prod        0 present

Baseline: web-prod  (rev 7, auto-publish from web-test, repos first)
  [Entries] [Revisions + diff] [Assigned to] [Cache]
  Assigned to:  web-prod-grp (follow)   db-canary (pinned rev 6)   [ + Add group/server ]

Server page > Baselines
  web-prod (Standard, rev 7)   min-openssl (Minimum, rev 2)          [ + Add ]
  Effective:  openssl 3.0.13 (minimum) | nginx held 1.24.* | curl 8.5.0-2 (web-prod)
```

## 8. Phased build

1. Data model, assignment (both UIs), Standard baselines from deployments, apply-in-plan with preflight, holds.
2. Minimum and Do-not-install kinds, precedence engine, alerts, native deny blocks.
3. Stage job and patch cache.
4. Capture, rule resolution, screening utility, import, auto-publish and approval.
