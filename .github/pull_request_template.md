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
- [ ] I added or updated tests for my change (or explained above why none are needed)
- [ ] If users will notice the change, I updated the docs (README, `mcpx.yaml`) and `CHANGELOG.md`

## Security

<!-- If your change touches auth, policy, TLS, input parsing, file access or
subprocesses: say how it fails safely and which test covers it. Also confirm
no secrets are logged, and explain any new dependency. See "Coding standards":
https://github.com/rohitgollarahalli/mcpx/blob/main/CONTRIBUTING.md#coding-standards
Otherwise leave N/A. -->

N/A
