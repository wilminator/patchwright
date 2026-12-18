# Patch downloader (design draft)

Status: draft for review. Branch: `staging-patch-downloader`.

## Goal
Patchwright fetches updates directly from each OS vendor's public repository
and pushes the files to hosts itself, bypassing the host's own download
mechanism (apt/dnf/zypper/Windows Update downloads). Hosts then only install.

## Defaults chosen (change any of these)
| Question | Default |
|---|---|
| Sources | Linux: vendor repo metadata (apt Packages/Release, rpm repomd.xml, zypper repomd); Windows: Microsoft Update Catalog (existing `internal/winupdate`) |
| What is fetched | Packages that scans show as available on managed servers, plus anything a baseline revision references |
| When | Scheduled sync (default nightly) plus "Download now"; optional bandwidth cap and time window |
| Storage | Reuse the patch cache / artifact store (`PATCHWRIGHT_ARTIFACT_DIR`), one copy per SHA-256, existing quota and retention |
| Verification | Check size + SHA-256 from signed repo metadata; verify the metadata signature (GPG / Release.gpg) where the vendor key is configured |
| Delivery | Patchwright pushes files to the host over the existing transport (SSH/WinRM/agent) and installs from local files with the package manager; hosts need no internet access |
| Opt-in | Per source and per server/group; off by default |

## Pieces
1. Source definitions: per-distro repo URLs derived from the server's
   os-release/arch, user-extensible, with proxy support.
2. Metadata sync: fetch and parse repo indexes, record which versions exist.
3. Downloader: fetch needed files into the cache, verify, enforce quota.
4. Job integration: a deployment plan chooses "from Patchwright downloader";
   existing install-from-cache path is reused.
5. UI + API + docs (with screenshots), decision rows from 149.

## Open questions
- Which distros first (suggest Ubuntu/Debian and RHEL family via repomd, then SUSE, Windows via catalog)?
- Authenticated repos (RHEL subscription, Oracle ULN)? Suggest phase 2.
