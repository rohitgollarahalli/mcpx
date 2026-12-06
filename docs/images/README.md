# Images

- `mcpx-scan.png`: README hero. Abridged real `mcpx scan examples/scan/mcp.json` output, in the order it prints. Findings shown keep their exact wording; omitted findings are marked `… N more findings`. The `Configs`/`Servers` headers and two quote lines are left out, and the `Next:` block is condensed to its command. Laid out in `mcpx-scan.html`; update it if the scanner's output changes.
- `social-preview.png`: the 1280×640 GitHub social preview (Settings → Social preview), from `social-preview.html`.

Regenerate with headless Chrome:

```bash
google-chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 --window-size=1228,690 --screenshot=mcpx-scan.png mcpx-scan.html
google-chrome --headless=new --hide-scrollbars --window-size=1280,640 --screenshot=social-preview.png social-preview.html
```

## scan-demo.gif

The README hero: a recording of `mcpx scan examples/scan/mcp.json` against the deliberately poisoned demo servers (11.6 s, about 250 KB). Redo it whenever the scan output changes. Run from the repository root:

```bash
python3 docs/images/render-demo.py
```

`render-demo.py` builds mcpx, runs the real scan (stderr dropped), draws a dark terminal frame by frame as HTML, screenshots each frame with headless Chrome and stitches them with ffmpeg and gifsicle. It needs Go, python3 (standard library only), `google-chrome`, `ffmpeg` and, optionally, `gifsicle`. It refuses to produce a recording of 20 s or more. Keep the GIF under 1 MB. Set `KEEP_FRAMES=<dir>` to keep the intermediate HTML and PNG frames.

`scan-demo.tape` is an alternative [VHS](https://github.com/charmbracelet/vhs) script for the same recording (`vhs docs/images/scan-demo.tape`, needs `ttyd` and `ffmpeg`). It has not been run, so treat it as untested. `render-demo.py` is the one that produced the checked-in GIF.
