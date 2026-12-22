# Homebrew formula for mcpx. This file lives in the mcpx repository as the
# source of truth; to publish it, copy it to Formula/mcpx.rb in a separate
# tap repository named rohitgollarahalli/homebrew-tap (see docs/install.md).
#
# The url and sha256 values below are the real v0.5.0 release assets, taken
# from that release's checksums.txt. For a new release, change `version` and
# replace all four sha256 values with the matching lines of its checksums.txt.
class Mcpx < Formula
  desc "Security scanner and gateway for MCP servers"
  homepage "https://github.com/rohitgollarahalli/mcpx"
  version "0.5.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_darwin_arm64.tar.gz"
      sha256 "a6a49182d36c937a9c037584f02e6b3a97a95981b272455a9e40592c8b4eb1f3"
    end
    on_intel do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_darwin_amd64.tar.gz"
      sha256 "0489f1875254f65976767b13ee140316e8c0a7ba7cbec08aed832b778436f432"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_linux_arm64.tar.gz"
      sha256 "472b5c99ffe384a0da60f301a7848a61cc705234bf541c51936425c4ecf02913"
    end
    on_intel do
      url "https://github.com/rohitgollarahalli/mcpx/releases/download/v#{version}/mcpx_#{version}_linux_amd64.tar.gz"
      sha256 "09c5b50c3d1caf5413c61ff536973eedf6f7ae8c450e93080bd671db084048e9"
    end
  end

  def install
    bin.install "mcpx"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpx version")
  end
end
