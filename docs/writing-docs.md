# Writing the documentation

For people who change Patchwright.

- **Directions describe the product as it is today.** They never say what
  it used to do or what it will do. History and reasons go in
  [decisions.md](decisions.md); plans and known gaps in
  [roadmap.md](roadmap.md).
- **Every procedure in the web UI has a current screenshot.** The images in
  `docs/images/` are generated from a seeded Patchwright, not edited by
  hand. After a change that alters the UI, run `make docs-screenshots` and
  commit the images with the change and with the text that describes them.
- `make docs-check` verifies the rules that a program can check. CI runs
  it, and retakes all screenshots, on every pull request.

How the screenshots are made and how to add one:
[scripts/docs-screenshots/README.md](../scripts/docs-screenshots/README.md).
