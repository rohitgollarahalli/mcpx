# Homebrew formula for mcpx. This file lives in the mcpx repository as the
# source of truth; to publish it, copy it to Formula/mcpx.rb in a separate
# tap repository named rohitgollarahalli/homebrew-tap (see docs/install.md).
#
# TODO right after the 0.5.0 tag is published: the four sha256 values below
# are still the 0.4.0 archive checksums, so this formula does not install
# 0.5.0 yet. Replace them with the matching lines of the 0.5.0 checksums.txt.
# For every later release, change `version` and all four values the same way.
class Mcpx < Formula
  desc "Security scanner and gateway for MCP servers"
  homepage "https://github.com/rohitgollarahalli/mcpx"
  version "0.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_darwin_arm64.tar.gz"
      sha256 "5cd193eba6d89400c4c746784ef162c386efcaa88eb97b2776eee565aad8036d"
    end
    on_intel do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_darwin_amd64.tar.gz"
      sha256 "0698ad478a15e05ce88eebe8234871e9c3b2fef154ba4513061939354643a063"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_linux_arm64.tar.gz"
      sha256 "8aa9a66ae8e84c45d2e9cf7155b68a2fa496a3c07fad29bde5ce23698d0454d6"
    end
    on_intel do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_linux_amd64.tar.gz"
      sha256 "b4091d629c5bea39b697f5218541424f1b262b10980fd59b5ea59d8a63bd704d"
    end
  end

  def install
    bin.install "mcpx"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpx version")
  end
end
