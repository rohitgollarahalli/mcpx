# Install

| Method | Command |
|---|---|
| Install script (Linux, macOS) | `curl -fsSL https://raw.githubusercontent.com/rohitgollarahalli/mcpx/main/install.sh \| sh` |
| Prebuilt binaries | [Releases](https://github.com/rohitgollarahalli/mcpx/releases) (Linux, macOS, Windows; amd64 and arm64). Verify with `checksums.txt`. |
| Docker (linux/amd64, linux/arm64) | `docker run -p 8080:8080 -v "$PWD/mcpx.yaml:/etc/mcpx/mcpx.yaml" ghcr.io/rohitgollarahalli/mcpx` |
| Go 1.26+ | `go install github.com/rohitgollarahalli/mcpx/cmd/mcpx@latest` |
| From source | `git clone https://github.com/rohitgollarahalli/mcpx && cd mcpx && go build -o mcpx ./cmd/mcpx` |

- The install script downloads the release binary for your system, checks its SHA-256 checksum and installs it to `~/.local/bin`. Set `MCPX_VERSION=v0.4.0` to pin a release and `INSTALL_DIR=/usr/local/bin` to change the location.
- The released Docker image runs as a non-root user (uid 65532) on a distroless base, so the mounted config must be world-readable (`chmod 644 mcpx.yaml`). Inside the container, `localhost` is the container itself, so point backend URLs at hosts it can reach. (The `Dockerfile` for building from source also runs as non-root, on Alpine.)
- Use Docker for the gateway. `mcpx scan` reads your local client configs, so run it from a binary.
- Release archives are signed. See [SECURITY.md](../SECURITY.md#verifying-a-release).
