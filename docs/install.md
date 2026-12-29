# Install and try mcpx

You can run `mcpx scan` without installing anything permanent and without piping a script into your shell. Pick the first line that fits your machine.

## Try it without installing

| You have | Command | Status |
|---|---|---|
| Go 1.26 or newer | `go run github.com/rohitgollarahalli/mcpx/cmd/mcpx@v0.5.0 scan` | Run by the author. Downloads and builds from the Go module proxy, runs once, leaves nothing on your PATH. The first run compiles, so it takes a little while. |
| Docker | See [Docker, and what it cannot see](#docker-and-what-it-cannot-see) | **Untested.** Not run with Docker yet, and it cannot start `npx` or `python` servers. |
| Homebrew | `brew install rohitgollarahalli/tap/mcpx` | **Not available yet:** the tap repository does not exist. See [Homebrew](#homebrew). |

Pinning `@v0.5.0` runs a release you can look at. `@latest` also works and is handy for a quick look, but it runs whatever is newest at that moment; the Go checksum database only proves everyone gets the same bytes, not that the code was reviewed by you. Replace the version with the one you want.

`go run ... scan` with no path looks for the client configs of Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI and Cline. If it finds none it says so and exits with status 2; pass a config file explicitly in that case.

### Docker, and what it cannot see

The release workflow publishes the image to `ghcr.io/rohitgollarahalli/mcpx`: one tag per release plus `latest` (see the [packages page](https://github.com/rohitgollarahalli/mcpx/pkgs/container/mcpx) for the list), for linux/amd64 and linux/arm64. The image entrypoint is `mcpx`, so everything after the image name is a normal `mcpx` argument.

The image runs as uid 65532 by default and only sees what you mount. Client configs are often mode 600 (for example `~/.claude.json`), which that user cannot read, so run the container as yourself with `--user` and mount the config read-only. No copy, no `chmod`, and the file's tokens never become readable by anyone else. Check the path first: if it does not exist, Docker mounts an empty directory there instead, and if it is a symlink (dotfile managers do this), mount the real file. The mount is read-only, so to write a baseline or `-o` report, also mount a writable directory.

```bash
# Linux; Cursor shown, use the path of any client config
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$HOME/.cursor/mcp.json:/cfg/mcp.json:ro" \
  ghcr.io/rohitgollarahalli/mcpx:0.5.0 scan /cfg/mcp.json
```

Know the limits before you rely on it:

- The container does not discover your client configs by itself.
- The image is a minimal distroless image. It has no `npx`, `uvx`, `node` or `python`, so a stdio server that your client starts with one of them cannot start inside the container, and `mcpx scan` reports it as "could not be scanned" and exits non-zero (status 2, or 1 if other servers already have findings) rather than calling the config clean. The container can scan servers that need only the network (http and SSE).
- To scan stdio servers the way your client starts them, run `mcpx` on the host (Go, the install script or a prebuilt binary).

This Docker route has not been run on a machine with Docker by the author of this page. Please open an issue if it does not behave as described.

## Install

| Method | Command |
|---|---|
| Install script (Linux, macOS) | `curl -fsSL https://raw.githubusercontent.com/rohitgollarahalli/mcpx/main/install.sh \| sh` |
| Prebuilt binaries | [Releases](https://github.com/rohitgollarahalli/mcpx/releases) (Linux, macOS, Windows; amd64 and arm64). Verify with `checksums.txt`. |
| Docker, gateway (linux/amd64, linux/arm64) | `docker run -p 8080:8080 -v "$PWD/mcpx.yaml:/etc/mcpx/mcpx.yaml" ghcr.io/rohitgollarahalli/mcpx` |
| Go 1.26+ | `go install github.com/rohitgollarahalli/mcpx/cmd/mcpx@v0.5.0` |
| From source | `git clone https://github.com/rohitgollarahalli/mcpx && cd mcpx && go build -o mcpx ./cmd/mcpx` |

### Install script

If you would rather read it first, download `install.sh`, read it, then run `sh install.sh`. It downloads the release archive for your system, checks its SHA-256 against the release's `checksums.txt`, and installs `mcpx` to `~/.local/bin`. When it finishes it tells you what to run next: `mcpx scan` if the install directory is on your PATH, otherwise the full path to the binary and the line to add to your PATH.

| Variable | Meaning |
|---|---|
| `MCPX_VERSION` | Release to install, such as `v0.5.0`. Default: the latest. |
| `INSTALL_DIR` | Where to put the binary. Default: `~/.local/bin`. |

### Prebuilt binaries

Download the archive for your system from [Releases](https://github.com/rohitgollarahalli/mcpx/releases) and check it against `checksums.txt`. For v0.3.0 and later, `checksums.txt` itself is signed with cosign (keyless, a `checksums.txt.sigstore.json` bundle): verify that signature first, then check the archive against the file. The commands are in [SECURITY.md](https://github.com/rohitgollarahalli/mcpx/blob/main/SECURITY.md#verifying-a-release); the cosign step has not been run by the author of this page. v0.2.0 has checksums only.

### Homebrew

The formula is in this repository at [`packaging/homebrew/mcpx.rb`](https://github.com/rohitgollarahalli/mcpx/blob/main/packaging/homebrew/mcpx.rb). It installs 0.5.0. It has not been run through `brew audit` or `brew test`. Homebrew installs from a tap, which is a separate GitHub repository, and that repository has not been created yet, so `brew install` does not work today. (Homebrew 4.6.4 and later also reject `brew install ./formula.rb` from a loose file unless `HOMEBREW_DEVELOPER` is set; see [Homebrew/brew#20414](https://github.com/Homebrew/brew/pull/20414).) Use one of the other routes for now.

For the maintainer, to publish the tap: create the public repository `rohitgollarahalli/homebrew-tap`, copy the formula to `Formula/mcpx.rb`, and commit. Users then run `brew install rohitgollarahalli/tap/mcpx`. After each release, update `version` and the four `sha256` lines from that release's `checksums.txt`. The `brews:` section in `.goreleaser.yaml` can do this automatically once the tap exists and the release workflow has a token with write access to it.

### Docker (the gateway)

The released image runs as a non-root user (uid 65532) on a distroless base, so the mounted config must be world-readable (`chmod 644 mcpx.yaml`). Inside the container `localhost` is the container itself, so point backend URLs at hosts it can reach. (The `Dockerfile` for building from source also runs as non-root, on Alpine.) Use Docker for the gateway; for `mcpx scan`, prefer a binary, see above.

### From source

`go build -o mcpx ./cmd/mcpx` in a clone produces the binary in the current directory.
