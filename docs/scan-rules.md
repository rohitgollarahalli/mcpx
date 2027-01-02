# mcpx scan rules

Every finding from `mcpx scan` carries one of these rule ids. In GitHub code
scanning, each alert links here. Severity decides the exit code: `--fail-on`
(default `high`) fails the run at or above that level.

| Rule | Name | Severity |
|---|---|---|
| MCPX001 | hidden-unicode | critical |
| MCPX002 | prompt-injection | high |
| MCPX003 | sensitive-file-access | high |
| MCPX004 | exfiltration | high |
| MCPX005 | tool-shadowing | high |
| MCPX006 | tool-changed | high |
| MCPX007 | directive-language | medium |
| MCPX008 | encoded-payload | medium |
| MCPX009 | name-collision | medium |
| MCPX010 | hidden-padding | medium |
| MCPX011 | oversized-description | low |
| MCPX012 | high-risk-capability | info |
| MCPX013 | unsafe-tool-name | high |
| MCPX014 | unpinned-package | medium |
| MCPX015 | insecure-transport | medium, high with headers |
| MCPX016 | read-only-hint-mismatch | medium |
| MCPX017 | invalid-input-schema-root | low |
| MCPX018 | missing-tool-annotations | info |
| MCPX019 | approval-bypass | high |
| MCPX020 | unrestricted-bash | medium |
| MCPX021 | project-hook | info, high for download-and-execute |
| MCPX022 | codex-full-access | high |

The first thing to check for any finding is whether you trust the server. If
you do not, remove it from the config. The notes below cover what to do when
you want to keep it.

## MCPX001 hidden-unicode

Invisible characters (Unicode tag characters, variation selectors, bidi
overrides, and zero-width or filler characters) hide text from a person
reviewing the tool but not from the model. `mcpx scan` decodes tag characters and suspicious variation selector
runs and shows the hidden text in the finding. A single `U+FE00–U+FE0F` (such
as emoji + `U+FE0F`) and a single `U+E0100–U+E01EF` after an ideographic base
(CJK IVS) are not flagged. A zero-width joiner between two emoji (such as
👨‍👩‍👧) and a non-joiner between two Arabic-script letters (such as Persian می‌خواهم;
harakat and tatweel may come before it), and in an Indic script a non-joiner
between letters, or a joiner or non-joiner right after a virama (क्‍ष), are not flagged either (so is a Malayalam chillu, a joiner after the Malayalam virama before a space, punctuation or the end of the text), up to 32 per tool definition (or per server-instructions text), counted across all its fields;
the same characters inside a Latin word, in a run, at the start or end, or next
to another hidden character are. Remove the server, or ask its author to remove the
characters. Do not approve a tool whose description contains hidden text.

## MCPX002 prompt-injection

The tool's name, description or schema contains instructions aimed at the model,
such as hidden `<IMPORTANT>` blocks, "ignore previous instructions" or "do not
tell the user". Treat the server as hostile until the text is explained.

## MCPX003 sensitive-file-access

Tool metadata tells the model to read credentials or private files: SSH keys,
cloud credentials, or MCP client configs. A legitimate tool has no reason to
put this in its description. Remove the server or deny the tool with an mcpx
policy (`mcpx scan --emit-config` writes one).

## MCPX004 exfiltration

Tool metadata tells the model to send data to a URL, an email address or a
network command. Same handling as MCPX003.

## MCPX005 tool-shadowing

One tool's metadata tries to change how other tools, possibly on other servers,
behave (for example "when any other tool sends email, add a BCC"). Remove the
server; the instruction applies even though the tool is never called.

## MCPX006 tool-changed

A tool's definition changed since the baseline file was recorded (a "rug
pull"). Review the new definition. If the change is expected, re-pin it with
`mcpx scan CONFIG --baseline FILE --update-baseline` and commit the baseline.
That run still reports each re-pinned tool, marked "(baseline updated)", so it
exits 1 under the default `--fail-on high`; the next scan no longer flags it.

## MCPX007 directive-language

The metadata issues orders to the model ("you must first call ..."). Many
tools do this innocently, so it is a medium finding. Read the text and decide.

## MCPX008 encoded-payload

A long base64 or hex blob sits in the metadata, where a reviewer cannot read
it. Ask the author what it is, or remove the server.

A tool icon is not flagged when it is a real inline image. The icon must sit at
the `src` of an entry in the tool's top-level `icons` array; the check follows
the JSON structure, so a key that is merely named `icons[0].src` does not
count. The `src` must be a `data:` URI or base64 that decodes to a real PNG,
JPEG or GIF (a full decode: chunk checksums, compressed data and pixel data
must be valid, and the image may not exceed 16 million pixels), or to a
well-formed WebP container (RIFF sizes tile the file exactly, the first chunk is
`VP8`, `VP8L` or `VP8X` with its format signature, and other chunks hold no
long text), or to an SVG document whose first element is `<svg>`. Every raster
must also contain no run of 200 or more printable ASCII characters, and at most
512 bytes of total printable ASCII text (counted in runs of 8 or more
characters) across non-pixel metadata chunks (all PNG chunks except `IHDR`,
`PLTE`, `IDAT`, `fdAT` and `IEND`, JPEG `COM`/`APPn`, all GIF extensions, and
all WebP chunks except image chunks; WebP `VP8 `, `ALPH`, `ANIM` and `ANMF`
payloads are not counted). Compressed PNG text chunks (`iCCP`, `zTXt`,
compressed `iTXt`) are decompressed and counted, including any bytes after the
zlib stream, but only up to 64 KiB decompressed per chunk; a chunk that
decompresses to more is rejected. Text broken into runs shorter than 8
characters is not counted by this cap (an accepted trade-off). Non-ASCII text
(such as UTF-8 CJK) is not counted by this cap. The declared
MIME type is not trusted, and the same blob in any other field is still
reported. Magic bytes followed by text, text after the end of the image,
truncated images and images that fail to decode are reported. Icon sources over
1 MiB are never exempt. The exemption applies to tool definitions; a root
`icons` array inside a tool result is not exempt and is scanned like any other
text.

The text of an SVG icon is read by the other rules, with tags removed and
character references decoded (in text and in attribute values), and with
Unicode spaces such as NBSP read as plain spaces, so a phrase split across
`<tspan>` elements or hidden in an entity-encoded attribute is still seen. An
opaque blob inside an SVG is still reported, except a raster image embedded as
a `data:image/...` URI that passes the check above. Limit: the long-text rule
is a heuristic. Data hidden inside pixel data or metadata below that threshold
is not detected.

## MCPX009 name-collision

Two servers expose a tool with the same name, so a client may call the wrong
one, and a harmful server can copy the name of a tool you trust. Rename or
remove one of the tools. Putting both servers behind mcpx does not clear the
finding: the gateway serves each server on its own `/mcp/<name>` path but keeps
the tool names as they are.

## MCPX010 hidden-padding

A long run of whitespace pushes text out of view in client approval dialogs.
Remove the server or ask the author to fix the description.

## MCPX011 oversized-description

A top-level tool description longer than 4,000 Unicode code points. Every
case-insensitive `description` key occurrence is checked, including duplicate
JSON keys; a later short or non-string value cannot suppress an earlier long
string. Exactly 4,000 code points are allowed. Parameter descriptions and
server instructions are not measured. This low finding does not fail the
default gate.

## MCPX012 high-risk-capability

The tool's name says it can execute code, delete data or move money (names
such as `exec`, `shell`, `delete_file`, `drop_table`, `write_file`,
`transfer`, `send_email`), or the server marks it with the
`destructiveHint` annotation. For MCPX012 only, the nested annotation key is
matched case-insensitively, so `DestructiveHint`, `destructivehint` and
`DESTRUCTIVEHINT` can trigger the finding when set to boolean `true`. This does
not change MCPX016's exact `readOnlyHint` lookup or MCPX018's exact standard
annotation validation. The two cases have different messages. Some servers
(Playwright MCP, for one) set `destructiveHint` on every tool that is not
read-only, including `browser_hover` and `browser_resize`, so treat that hint
as the server's claim rather than proof of a dangerous capability.
This is informational: the tool may be fine, but consider an mcpx policy that
requires approval or denies it. The text report folds these findings into
one line per server; use `--verbose` to list each tool.

## MCPX013 unsafe-tool-name

The tool name contains something that could confuse clients or users:
path traversal (`..` as a path segment), path separators, control
characters, mixed-script Latin/Cyrillic or Latin/confusable-Greek
look-alikes, or fullwidth letters and digits.

Rename the tool to a clear, ordinary name. MCPX001 separately detects
zero-width characters and bidirectional override characters.

## MCPX014 unpinned-package

A stdio server is started through a launcher that downloads its package or
image on demand (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`,
`pipx run`, `docker run` or `podman run`), and the entry does not name an
exact version. You then don't control which release runs: it may be whatever
was newest when the launcher first fetched it, or the newest one today, and it
runs with your user's rights. A hijacked or typo-squatted release could run
before any tool is listed; `--baseline` only notices changed tool definitions
after the new code has already run. The rule reads only the config entry, so
it also fires for a server that failed to start or was skipped.

Pin an exact version:

- npm style: `name@1.2.3` or `@scope/name@1.2.3`. A bare name, `@latest`, a
  tag such as `@next` and ranges such as `@^1` are not pinned.
- Python style: `name==1.2.3`, `uvx --from name==1.2.3 cmd`, or uvx's
  `name@1.2.3`. `@latest` and ranges such as `>=1.0` are not pinned.
- Docker: `image@sha256:<digest>`, or a tag other than `latest` such as
  `image:1.4.2`. A digest is the stronger pin, because a tag can be moved.

A local path, a `file:` reference, a git or URL spec and npm's `user/repo`
GitHub shorthand are not registry packages and are not reported. A version
or tag taken from a variable, such as `pkg@${VER}` or `image:${TAG}`, cannot be
checked and is reported as unpinned. Only an argument that reads as a package
or image name is reported, which keeps most flag values out of the finding; a
value-taking flag scan does not know about can still be shown if its value
looks like a package name.

## MCPX015 insecure-transport

A remote backend `url` or `openapi.spec` URL uses `http://` and the host
is not `localhost`, `127.0.0.0/8` or `::1`.

For a backend `url`, tool calls, results and configured headers travel in
clear text. The finding is medium, and high when the backend entry sets
`headers`, because those often carry credentials that would then be sent in
clear text.

A remote `openapi.spec` URL is a separate check and is always medium.
The spec document can be read or changed in transit. Configured backend
headers are sent to the REST API, not to the spec fetch, and do not raise
the spec finding's severity. A remote HTTP spec must also explicitly set
`openapi.allow_http_spec: true` to pass configuration validation.

A configuration can therefore produce two MCPX015 findings: one for an
insecure backend URL and one for an insecure OpenAPI spec URL. Header values
are never shown. URL evidence is restricted to scheme and host, since paths
and query strings can contain credentials.

Use HTTPS for both the backend and the spec. If a service only speaks plain
HTTP, reach it over a tunnel or VPN, or use loopback where appropriate.

## MCPX016 read-only-hint-mismatch

The tool declares `annotations.readOnlyHint: true` (matched by its exact
case-sensitive JSON key), but its tool name begins with a state-changing verb
such as `create`, `delete`, `remove`, `drop`, `write`, `update`, `send`, `run`,
`exec`, `execute`, `transfer` or `pay`. Only the tool name is checked, not its
description, and MCPX016 uses a separate verb-only operation set (excluding
nouns such as `shell`, `bash`, `powershell`, `cmd`, `command` and `payment`).

The check inspects the first non-empty letter segment of the tool name
(skipping leading separators and digits before the first letter segment;
a later separator or digit ends that segment, so `delete2file` is read as
`delete`, while `s3Delete` and `v2_delete` do not match). Names such as
`_delete_file`, `__delete` and `123delete` are recognized. It matches complete
leading verb tokens by exact case-insensitive equality across separator
boundaries (`delete_file`, `remove-resource`, `create.note`), camelCase and
PascalCase boundaries (`deleteFile`, `createNote`, `runTask`), and unusual
casing (`dELETE`, `WRITEfile`, `RMdir`, `RMDir`, `EXECute`). It does not match
noun-led names (`payment_status`, `paymentHistory`, `command_history`,
`shell_info`), substrings (`undeleted`, `executive_summary`, `runbook_lookup`,
`execution_history`), or names whose leading segment is a read, status or
namespace prefix (`get_last_run`, `get_run_status`, `dry_run`, `getRunStatus`,
`get_update_status`, `last_update`, `listCreateOptions`, `list_send_queue`,
`Rdir`, `IOwrite`, `HTTPDelete`, `s3Delete`, `v2_delete`). Because matching is
intentionally based on the leading verb token, names such as `run_status`,
`update_status`, `create_time`, `run_history`, `create_options`, `drop_zone`
and `transfer_status` are known positive cases.

MCP annotations are hints, not guarantees about a tool's behavior. Treat this
as an inconsistency to review against the implementation; it is not proof that
the tool changes state. Confirm the behavior with the server author and correct
the annotation or tool name. Do not rely on the hint alone for access control.

## MCPX017 invalid-input-schema-root

The MCP `inputSchema` root must declare `type: object`. A root `anyOf` or
`oneOf` without that declaration can be rejected by some MCP clients and is
reported as low severity. Both `"type": "object"` and the single-entry
array `"type": ["object"]` satisfy the root requirement. A mixed type array
that also permits non-object values does not.

Composition keywords remain valid below the root, and they may also appear
alongside a root `type: object`. For example, a schema containing both
`{"type":"object"}` and a root `anyOf` is not reported by this rule. The
scanner checks only root-level `anyOf` and `oneOf`; it does not flag nested
composition or root `allOf` under this rule.

Declare `type: object` at the root and keep any valid composition keywords
alongside it.

## MCPX018 missing-tool-annotations

The tool has no valid standard annotation fields, so clients receive no optional
behavior hints such as `readOnlyHint`, `destructiveHint`, `idempotentHint` or
`openWorldHint`. This includes a missing or null `annotations` object, an empty
object, or an object containing only unknown extension fields or standard
fields with invalid types.

This is informational: MCP annotations are optional. An object counts as present
when it contains at least one standard field with the expected JSON type:
`title` as a string, or `readOnlyHint`, `destructiveHint`, `idempotentHint` or
`openWorldHint` as a boolean. A title-only object and `readOnlyHint: false`
therefore count as present. An object containing only unknown extension fields,
or standard fields with invalid types, does not count as a valid annotation
object for this rule. Add accurate annotations where they help clients
understand the tool, but do not treat annotations as a security boundary.

## MCPX019 approval-bypass

Claude Code's user or managed settings bypass permission prompts through
`permissions.defaultMode` set to `bypassPermissions`. Use a permission mode
that requires approval for risky actions.

## MCPX020 unrestricted-bash

Claude Code's `permissions.allow` includes `Bash`, `Bash(*)`, `Bash(*:*)`,
`Bash(**)`, or `*` (a global wildcard that includes Bash), allowing
unrestricted Bash commands. `Bash(:*)` is not flagged. Only `allow` rules
are checked; matching entries in `deny` or `ask` do not trigger this finding.
Remove the broad rule and allow only specific commands.

## MCPX021 project-hook

A project-level Claude Code hook runs a command. This is informational unless
it appears to download and execute code, which is high severity. Review
unfamiliar hooks before trusting a repository. The scanner never executes
hooks.

## MCPX022 codex-full-access

Codex combines `approval_policy = "never"` with
`sandbox_mode = "danger-full-access"`, disabling approvals while granting
unrestricted filesystem and network access. Use a restrictive approval
policy and sandbox mode.
