# Development and GitHub agent workflow

These instructions apply to humans and agents (including the GitHub Copilot
cloud agent) working on Keystone.

The workflow is adapted from [obra/superpowers](https://github.com/obra/superpowers),
reviewed at commit `22f0b463e7a5e579904dd6211a520321035526f7`
(© 2025 Jesse Vincent, MIT; notice in [`third_party/superpowers.LICENSE`](third_party/superpowers.LICENSE)).
This is a repository-specific adaptation of its planning, test-driven
development, systematic debugging, review, and verification practices — not an
installed plugin, and not a claim that GitHub cloud agents can run Claude Code
hooks.

## For humans and agents assigned to GitHub issues

1. **Understand first.** Read the issue, its discussion, and the relevant code.
   Clarify consequential ambiguity in an issue comment; otherwise state small,
   reversible assumptions in the PR.
2. **Plan on GitHub.** Put a short checklist in the PR description naming the
   affected files, acceptance criteria, and tests (see
   `.github/pull_request_template.md`). Keep durable decisions in the issue/PR
   rather than local planning files that disappear with an agent session.
3. **Test, then implement.** For fixes and behavior changes, add a focused Go
   regression test, run it to observe the expected failure, implement the
   smallest fix, then rerun it. Test handlers with `httptest` and temporary
   SQLite databases (`newTestServer` in `helpers_test.go`); cover normal HTML
   and HTMX responses and invalid input.
4. **Debug from evidence.** Reproduce failures, inspect logs and failing
   assertions, and test one explanation at a time. Avoid unrelated refactors.
5. **Use the isolation already provided.** GitHub cloud agents work in the
   assigned branch/container. Do not create redundant worktrees, switch
   branches, push to the default branch, or require local-only plugin
   commands. Delegate only independent tasks; review the resulting diff before
   integrating.
6. **Verify before claiming completion.** Run the commands below, exercise
   changed browser flows (including a normal, non-HTMX form submission), and
   check persistence when storage changes. Report exact commands and outcomes
   in the PR, including limitations; a plausible implementation is not
   verification.
7. **Review and hand off.** Request an independent review against the
   acceptance criteria and the diff, fix relevant feedback, and rerun affected
   checks. Leave merging to the maintainer; do not auto-merge or rewrite shared
   history.

## Commands

```sh
# During iteration, select the relevant tests:
go test ./... -run TestAuthorizationCodeFlowWithPKCE -v
# Before handoff:
go test -race ./...
go vet ./...
go build ./...
# Formatting (check the diff afterwards):
gofmt -w *.go
```

GitHub Actions (`.github/workflows/ci.yml`) runs formatting, tests, vet, and
build for pushes and pull requests. `.github/workflows/copilot-setup-steps.yml`
pre-installs Go and warms the module/build cache for the Copilot cloud agent.

## Repository conventions

- Single `main` package at the repository root; templates and static files are
  embedded with `go:embed`.
- No database files or compiled binaries belong in commits (see `.gitignore`).
- Avoid new dependencies unless necessary; the only direct Go dependency is
  `modernc.org/sqlite`. Cryptography uses the standard library only.
- HTMX 2.0.8 is vendored in `static/htmx.min.js` with its Zero-Clause BSD
  license in `static/htmx.LICENSE`; it requires no CDN at runtime.
- Every form works without JavaScript: handlers return a fragment for HTMX
  requests (`HX-Request: true`) and POST/redirect/GET (or a full page with an
  error and `422`) for normal submissions. HTMX errors are swapped into
  `#form-error`.
- State-changing browser requests require the session CSRF token (`csrf` form
  field or `X-CSRF-Token` header). `http.CrossOriginProtection` additionally
  rejects cross-site browser POSTs (including `/login`); only the OAuth
  endpoints (`/authorize`, `/token`, `/userinfo`, `/introspect`) bypass it.
