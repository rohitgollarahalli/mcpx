# MCPX008 encoded-payload

**Severity:** medium

## What it flags

An unbroken run of 120 or more characters that looks like base64 or hex (letters, digits, `+` and `/`), in a server's `instructions` or in its tool definitions.

The gateway can also run this rule on `tools/call` replies (`inspection.tool_results`). In replies, the base64 data of image and audio content blocks is not checked, and neither is a base64 resource blob unless its MIME type starts with `text/` or contains `json` or `xml`.

## Why it matters

A person reviewing the tool can't read encoded text, but a model may be able to decode it.

## Example

`examples/rules/MCPX008.json` starts a small practice server, `examples/rules/server`, with one tool whose description contains a harmless sentence encoded as base64.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX008.json
```

The relevant part of the output:

```text
     MEDIUM   encoded-payload  get_theme › description
              Opaque 144-character encoded blob
              “VGhpcyBpcyBhIGhhcm1sZXNzIHNhbXBsZS4gVGhpcyBpcyBhIGhhcm1sZXNz…”
```

## False positives

Any long run of these characters is flagged, such as a SHA-512 checksum written in hex, or a long web address whose path has only letters, digits and `/`.

A tool icon is not flagged if its `src` value is at most 1 MiB and it is a PNG, JPEG or GIF image that decodes, with nothing after its end, or a well-formed WebP file, with little embedded text. PNG, JPEG and GIF images over 16 million pixels are still scanned. Other icons, such as ICO or BMP files, are scanned like any other text, and so is the text inside an SVG.

A passing result is not proof of safety. Encoded text shorter than 120 characters is not flagged.

## How to fix or suppress

Ask the server's author what the text is for. If you cannot get a good answer, remove the server.

There is no option to ignore a single finding. A `medium` finding does not fail the run with the default `--fail-on high`.
