# Documentation screenshots

The pictures in `docs/images/` are not drawn by hand. They are taken from a
real Patchwright running with demo data, so they can be retaken whenever
the UI changes.

```sh
make docs-screenshots      # Docker Compose: build, start, seed, capture, remove
make docs-check            # no Docker, no browser: the doc rules below
```

## What happens

`run.sh` does this, in order:

1. Starts the lab stack (`deploy/compose.yaml` plus `compose.docs.yaml`:
   throwaway secrets, port 18444) and builds the image from this checkout.
2. `seed.mjs` fills it through the REST API: credentials, ten servers
   (Linux and Windows), four groups, reboot dependencies, users, role
   mappings, a snapshot provider, a validation script, a deployment plan,
   a schedule and an artifact.
3. `seed.sql` adds what a scan would have found and the API cannot create:
   OS details, packages, pending updates, job history, agents, a changed
   SSH host key, a detected WSUS policy.
4. `capture.mjs` opens each page listed in `shots.mjs` with Playwright
   (1280 px wide, light theme) and saves `docs/images/<name>.png`. Three
   screens need live servers or the internet (the WinRM HTTPS check, the
   Microsoft Update Catalog search and the check whether a deployment's
   updates can be undone); for those `fixtures.mjs`
   supplies the HTTP answer, so the page is real but the data is canned.
5. Removes the stack and its volumes.

Without Docker: `run.sh --local` (read the header of the script). You need
Node 22 and Chromium for Playwright (`npx playwright install chromium`, or
set `PW_CHROMIUM` to a browser you have).

## Rules for the documentation

- **Directions describe the product as it is.** A page that tells people
  how to do something says how it works today: no "previously", "later",
  "phase 2", "not yet". History and reasons go in `docs/decisions.md`,
  plans and known gaps in `docs/roadmap.md`. `make docs-check` fails on the
  usual phrases (quote an error message in `code` to get past it).
- **Every UI procedure has a current screenshot.** Change the UI, then run
  `make docs-screenshots` and commit the changed images in the same pull
  request, together with the text that describes them.
- **Add a screenshot**: add an entry to `shots.mjs` (name, page, and a
  step that opens a dialog or tab if needed), run the capture, then embed
  `![what it shows](images/<name>.png)` in the page. `docs-check` makes sure
  the image exists, is used, and can be regenerated.
- **Demo data lives in `seed.mjs` and `seed.sql`.** If a screenshot needs
  something else on screen, add it there; keep names and addresses on
  `lab.example` or private ranges.

CI (`.github/workflows/ci.yml`, job `docs`) runs `docs-check`, retakes all
screenshots against the Compose stack (a renamed button or a broken page
fails the job) and uploads them as an artifact for review. It warns when a
pull request changes `web/src` but no image.
