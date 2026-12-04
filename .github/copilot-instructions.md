# Copilot instructions for Keystone

Keystone is a small Go OpenID Connect identity provider for CodeHavn apps
(organizations → cohorts → students/cohort admins, plus super admins).

Follow the development workflow in [`AGENTS.md`](../AGENTS.md) — an adaptation of
obra/superpowers (MIT, see `third_party/superpowers.LICENSE`). In short:

- Understand the issue and code first; ask in the issue only about consequential ambiguity.
- Put the plan (files, acceptance criteria, tests) as a checklist in the PR description.
- Write a failing `httptest` + temporary-SQLite regression test first, then the smallest fix.
  Cover normal HTML, HTMX, and invalid input.
- Debug from evidence; avoid unrelated refactors; stay on the assigned branch.
- Before handoff run `go test -race ./...`, `go vet ./...`, `go build ./...`, and `gofmt -l .`,
  exercise changed browser flows, and report exact commands and results in the PR.
- Request an independent review; never merge or rewrite shared history.
- Do not add dependencies beyond `modernc.org/sqlite`; never commit `*.db` files or binaries.
