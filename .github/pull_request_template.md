## What

<!-- One or two sentences: what does this PR change? -->

Fixes #<issue number>

## Why

<!-- What problem does this solve? Skip if the issue already says it. -->

## How I tested it

<!-- Commands you ran, and what you checked by hand.
For a bug fix: how you saw the bug before, and how you confirmed it's gone.
We can't review without this, so please fill it in. -->

## Checklist

- [ ] I read every line of my change and can explain it
- [ ] `go test -race ./...`, `go vet ./...` and `golangci-lint run` all pass, and I didn't edit existing tests just to make them pass
- [ ] I read the code around my change and checked I didn't break anything nearby
- [ ] I added or updated tests (a bug fix starts with a test that fails without the fix; docs-only changes can skip this)
- [ ] If users will notice the change, I updated the docs (README, `mcpx.yaml`) and `CHANGELOG.md`

## Security

- [ ] My change doesn't touch auth, policy, tool pinning, `tools/list` filtering, TLS, input parsing, file access or subprocesses
- [ ] If it does: it fails closed, a test covers that, no secrets are logged, and any new dependency is explained ([Coding standards](https://github.com/rohitgollarahalli/mcpx/blob/main/CONTRIBUTING.md#coding-standards))
