# Regenerate with: vhs docs/images/scan-demo.tape   (run from the repo root)
# Needs: vhs, ttyd, ffmpeg, Go. See docs/images/README.md.
Output docs/images/scan-demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 700
Set Padding 20
Set Theme "Dracula"
Set TypingSpeed 45ms
Set Framerate 12

# Build and warm the Go cache off camera, then use a plain prompt.
Hide
Type "go build -o /tmp/mcpx ./cmd/mcpx && go build -o /dev/null ./examples/poisoned-mcp" Enter
Wait
Type "export PS1='$ ' && alias mcpx=/tmp/mcpx && clear" Enter
Wait
Show

Sleep 700ms
Type "mcpx scan examples/scan/mcp.json 2>/dev/null"
Sleep 400ms
Enter
Sleep 2s
Wait+Screen /Summary/
Sleep 6s
