# Changes

Newest tagged release first. The **Unreleased** section at the top collects
changes that will ship in the next tag. Documentation MUST be updated with
every tag. At release, the Unreleased notes move into a section for that
tag, and a fresh Unreleased section stays at the top.

## Unreleased

- Add `docs/DEVELOPMENT-PLAN.md`, the Rust implementation development plan
  for octorsvpn. The plan is driven by octovpn-protocol tag
  `v1.0.0-draft.2` (commit `7caf80aab26a87f0065397616cad6ebbd9621b39`):
  goals, data shapes, crate layout, conformance, milestones comparable to
  the Go plan, config, versioning, re-pin procedure, and open protocol
  questions. Feature PRs target `dev`; `v0.Y.Z` tags are taken from
  `dev`; `main` receives releases.
- Re-pin the plan from `v1.0.0-draft.1` to `v1.0.0-draft.2`. The harness
  now compares vector labels with the claimed release by SemVer 2.0.0
  precedence. Current vector labels are `v1.0.0-draft.1`. Manifest
  protocol is `v1.0.0-draft.2`. The draft.1 vector-label ordering gap is
  resolved. Open-question text and the compatibility table are unchanged.
- Logo art already merged under `art/`: wordmark logo, logo without text,
  and round favicon (PR #1).
