# Changes

Newest tagged release first. The **Unreleased** section at the top collects
changes that will ship in the next tag. Documentation MUST be updated with
every tag. At release, the Unreleased notes move into a section for that
tag, and a fresh Unreleased section stays at the top.

## Unreleased

- Add `docs/DEVELOPMENT-PLAN.md`, the Rust implementation development plan
  for octorsvpn. The plan is driven by octovpn-protocol tag
  `v1.0.0-draft.1` (commit `8bb528729319a9b7932b83d0314afd6ff455e737`):
  goals, data shapes, crate layout, conformance, milestones comparable to
  the Go plan, config, versioning, re-pin procedure, and open protocol
  questions. Feature PRs target `dev`; `v0.Y.Z` tags are taken from
  `dev`; `main` receives releases.
- Logo art already merged under `art/`: wordmark logo, logo without text,
  and round favicon (PR #1).
