# Policy and tool integrity

Policy decides which tools a client may call and with what arguments. Tool integrity pinning decides whether a tool is still the tool you approved. Both run in the gateway, before a request reaches a backend.

## Tool-Level Access Control

Set allow and deny lists per server. `read_only: true` lets clients list tools but not call them. A tool on the deny list is denied even if it is also on the allow list.

```yaml
policy:
  allow_tools: [read_file, list_directory]
  deny_tools: [write_file, delete_file]
```

With `inspection.filter_tools_list: true`, denied tools are also stripped from `tools/list` responses, so the model never sees a tool it cannot call. Filtering is per client when auth provides an identity.

### Policy fails closed

A server (or the calling client) has a policy when it sets at least one of `read_only`, `allow_tools`, `deny_tools` or `tool_rules`. An empty `policy: {}` does not count. With a policy, mcpx refuses any request it cannot read exactly as the backend would. The refusal is `400` with a JSON-RPC error, with or without inspection. Refused requests are:

- a `tools/call` whose params do not parse: `arguments` that is not an object, a `name` that is not a string or is empty, or missing params (`arguments` absent or `null` is fine)
- a batch array
- invalid UTF-8, a byte order mark, trailing data or invalid JSON
- a `jsonrpc` or `method` of the wrong type
- an `id` that is not a string or a number that fits a float64: a null, boolean, object or array id, `1e999`, or a number longer than 64 characters
- whitespace other than space, tab, CR and LF around the message
- duplicate or case-variant top-level `jsonrpc`, `id`, `method` or `params` keys

Two more rules:

- For a tool with argument rules, an argument whose name differs from a rule's only in case (`Path` for `path`), or two arguments that collide when case is ignored, is denied with `403`. Tools without rules are unaffected.
- The method and tool name are matched exactly and are not normalized. `TOOLS/CALL` or `" rm"` (leading space) will not match `deny_tools: [rm]`, so such names are only safe with a backend that also matches exactly.

With no policy and no inspection the gateway forwards requests unchanged, with one exception: a batch array, a byte order mark and data after the JSON value are refused with `400` on every server, because the gateway cannot read what they carry (MCP removed batching in the 2025-06-18 revision). A body that is not JSON at all is still forwarded.

The policy rules above are pinned by language-neutral test vectors in [`testdata/conformance`](https://github.com/rohitgollarahalli/mcpx/blob/main/testdata/conformance/README.md): each case is a policy, the exact request bytes and the expected decision with a stable reason code. The Go test suite runs all of them, and other implementations of the policy (such as native add-ons) must pass the same set.

## Argument-Level Rules

Constrain what a tool may be called with, not just whether it may be called. Constraints (`equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`) are ANDed per argument and evaluated deterministically - violations return a `403` naming the violated rule.

```yaml
policy:
  tool_rules:
    read_file:
      args:
        path: { prefix: "/data/" }
    query:
      args:
        sql: { regex: "^SELECT ", required: true }
```

Scalar values compare as strings (bools and numbers normalized); a rule that targets a non-scalar value fails closed. `prefix` is a literal check - no path canonicalization.

### Blocking internal URLs (SSRF guard)

A model can be talked into calling a fetch-style tool with `url` set to `http://169.254.169.254/` or `http://localhost:6379/`. `deny_internal_urls` names the top-level arguments that hold a URL; mcpx reads each one and refuses the call when its host is a loopback, private, link-local, unspecified, multicast or other special-purpose address (the address list in `internal/egress`, which the gateway also uses when it fetches an OpenAPI spec and follows redirects), including the cloud metadata addresses `169.254.169.254` and `fd00:ec2::254`.

```yaml
policy:
  tool_rules:
    fetch:
      deny_internal_urls: [url, uri, endpoint]
      args:
        url: { prefix: "https://" }   # can be combined with the other constraints
```

A refused call gets HTTP `403` and a JSON-RPC error with code `-32600`. The message names the tool and argument, never the value: `tool "fetch" argument "url" points at an internal address (deny_internal_urls)`. The same sentence goes to the audit log as the entry's reason. The internal reason codes `arg_internal_url` and `arg_url_unparseable` are not sent to the client or written to the audit log; like every other policy denial, they exist only inside the engine (and in the conformance exemption list).

What the check understands:

- IPv4 in every form `inet_aton` and URL parsers accept: `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `0x7f.1`.
- IPv6 in brackets, with or without a zone id (`[fe80::1%25eth0]`), and IPv4 hidden in IPv6 (`[::ffff:127.0.0.1]`, NAT64, 6to4).
- `localhost`, `localhost.`, `*.localhost` and `localhost.localdomain`, plus the metadata names `metadata.google.internal`, `metadata.goog` and `instance-data`.
- Userinfo tricks: the host is what follows the last `@`, so `http://good.com@127.0.0.1` is refused.
- Upper-case schemes and hosts, trailing dots, percent-encoded hosts (`%31%32%37.0.0.1`), and tab, CR or LF characters that clients strip.
- Scheme-less values such as `127.0.0.1:8080/x`, `localhost:3000` and `//127.0.0.1`.
- A backslash is read both ways (clients disagree), and the stricter reading wins.

Non-ASCII hosts are refused. Clients map many non-ASCII characters to ASCII before they connect (IDNA/UTS 46 turns a soft hyphen, a zero-width space, circled letters such as `ⓛocalhost`, `127.0.0.①`, full-width digits and `。` into plain ASCII) and some strip Unicode whitespace and the byte order mark around the URL, so the gateway cannot tell which host the client will reach. Any non-ASCII character in the scheme or the authority (the part before the first `/`, `?` or `#`), including anything before the scheme and anything that a percent-escape decodes to, makes the value unparseable and the call is refused. This includes legitimate internationalised hosts: write `http://xn--bcher-kva.example/`, not `http://bücher.example/`. Non-ASCII in the path, query and fragment is fine. A host written as `127.0.0.1%2e-` is also judged by the text before the first `%`, because some parsers (Node's legacy `url.parse`) end the host there.

An absent argument passes: the rule only reads arguments that are present. If the tool has a default URL or must always receive one, add `required: true` under `args` for that argument so a call without it is refused.

Fail closed: a listed argument that is not a string (number, bool, `null`, array, object), is empty, has no host (`/etc/passwd`, `file:///x`, `mailto:a@b.c`), or has a malformed host or port (`http://1.2.3.4.5`, `http://[::1`) is refused. Internally, booleans, numbers and strings that cannot be read get `arg_url_unparseable`, except a number outside the range rules can compare exactly (`1e999`), which gets `arg_number_unsupported`; arrays, objects and `null` get `arg_non_scalar`. The last two are the codes every other argument rule uses. Either way the client sees a `403` (see above). A security rule that cannot read a value cannot vouch for it. Do not list an argument that may legitimately hold a relative path; give such a tool its own rule instead.

Argument names are not checked against the tool's schema (pinned by `TestDenyInternalURLsUnknownArgNameLoads`). mcpx does not know a tool's arguments when it loads the config (they come from the backend at run time), so a name that no tool argument uses is accepted and simply never matches. A typo such as `urll` therefore disables the check for that argument without an error. Config validation does reject a key with no value (`deny_internal_urls:`, `~` or `null`), an empty list, an empty or duplicate name, and any entry that is not a YAML string. A key with no value would otherwise load as if it were absent and leave the tool unguarded.

What it does **not** cover:

- **DNS rebinding and names that resolve to internal addresses.** The gateway does no DNS lookup. `http://internal.example.com/` is allowed even if that name points at `10.0.0.5`, and a name that resolves differently at check time and at connect time is not caught. Put network egress controls (a firewall, a proxy that resolves and then connects to the checked address) on the tool server for that.
- **Redirects.** The tool server may follow a redirect from a public URL to an internal one.
- **Nested arguments.** Only top-level argument names are checked, like every other argument rule. A URL inside an object or array argument is not read; listing that argument is refused as non-scalar.
- **URLs inside other text**, such as a prompt or a JSON string that contains a URL.
- Conformance vectors do not include this rule (the parser is Go-specific); other implementations need their own test set.

## Per-Client Policies

Give each caller an identity and a policy. Bearer and API-key auth accept several named credentials. OAuth takes the identity from a JWT claim (`identity_claim`, default `sub`). The effective decision is the **intersection** of the server policy and the client's override. Both must allow a call, so an override can only restrict the baseline, never widen it. When `clients:` overrides exist or `identity_claim` is set, an OAuth token whose identity claim is missing, empty or not a string is refused with `401` (it would otherwise be served as an unnamed client that no override applies to). Without either, such a token is still accepted as the unnamed client.

```yaml
auth:
  enabled: true
  type: bearer
  clients:
    - { name: ci-bot,  token: "ci-secret" }
    - { name: analyst, token: "analyst-secret" }

clients:
  ci-bot:
    servers:
      filesystem:
        allow_tools: [read_file]
```

Each client sees its own filtered `tools/list`, audit entries carry the client name, and the tool-call metric gains a `client` label.

## Tool Integrity Pinning

mcpx hashes the **full schema** of every tool (name, description and input schema) the first time a backend advertises it, then flags any later change. This catches **rug-pull tool mutation** (a server changing a tool definition after client approval), cross-server shadowing and full-schema poisoning: attacks where a server silently rewrites a tool the client already approved.

```yaml
inspection:
  tool_integrity: enforce   # off | warn | enforce
```

- **`warn`**: log a violation to the audit trail, pass the tool through.
- **`enforce`**: log it, drop the mutated tool from `tools/list`, and refuse `tools/call` to it. A refused call gets HTTP `403` and JSON-RPC error `-32600`, is never forwarded to the backend, and is written to the audit log. The reason starts with one of two codes:
  - `tool_schema_changed`: the tool's latest advertised schema differs from its pin.
  - `tool_not_pinned`: the gateway has not seen that exact tool name in a `tools/list` reply from that server. This covers a tool the backend never listed, a call made before any `tools/list`, a renamed tool, a tool dropped from the latest list, and a different spelling (names are compared exactly, so `READ_FILE` is not `read_file`). Clients must list tools before calling them, as the MCP lifecycle expects anyway. After a gateway restart the pins are gone, so list again first.

  The check uses the most recent `tools/list` the gateway saw. A tool that is fixed back to its pinned schema is callable again after the next list. Pinned schema hashes are per server. Which tools a client may call is tracked per client: each authenticated client identity (the one policy uses) has its own latest complete list, and a list only decides what that client may call. A server that answers one client with a shorter list (or an empty one) makes the omitted tools uncallable for that client only, until a list of that client includes them again. Nothing else the request carries (headers, sub-path, query) changes which list is used. A client that has not listed yet may call any tool that was pinned at an earlier list by any client. With `auth` off every request is the same anonymous client, so all of them share one list: a narrower list asked for by one narrows it for all, and isolation between callers needs authenticated identities. The gateway tracks the lists of up to 1,024 clients per server; a client past that is treated like one that has not listed (it may call pinned tools; its lists add to the pins and to the changed-schema marks, but a list of its own is not kept). A tool whose schema differs from its pin in any client's latest list is refused for every client (`tool_schema_changed`). A later list from any authenticated client that shows the pinned schema again lifts it for all; a list that shows a changed schema never does, and a client past the 1,024 limit cannot lift it (only a restart or a list from another client can). This also holds when the client that saw the change is gone, and with `auth` off, where any caller lifts it. A backend that answers some clients with a changed schema and others with the pinned one therefore flips the tool between blocked and callable with the order of their lists. Identities that contain a control character are never tracked. A `tools/list` request whose `cursor` is not a plain string, or is spelled ambiguously, never causes a drop. Cursors that are not unique per list (such as a plain offset) can make two interleaved clients lose a drop; that errs toward keeping a tool callable until the next complete list. For the same reason, clients that share an identity (for example anonymous ones) and flood the server with first-page requests can push each other's unfinished lists out of the gateway's memory (64 per client), which also keeps a removed tool callable until the next complete list. A `tools/list` reply with a duplicate or case-variant `nextCursor` key is blocked. A tool the backend leaves out of its latest complete `tools/list` is refused with `tool_not_pinned` until a list includes it again; it keeps its pinned hash, so it is still caught if it comes back changed. For a paginated list (`nextCursor`), the gateway drops nothing until the last page of a list that started at the first page has arrived, and a page it cannot place (for example after a restart) only adds tools. A backend that changes a tool and is never listed again is not detected: `mcpx` pins what the backend advertises, it does not re-check at call time. `warn` and `off` never refuse a call.

The baseline lives in memory. It survives config hot-reloads but is lost when the gateway restarts, so a tool that is already poisoned at the first `tools/list` after a restart is pinned as it is. For a baseline that persists, use `mcpx scan --baseline <file>` and commit the file (see [scanning](scanning.md)). Hashing is canonical (key-order independent), so legitimate re-serialization doesn't trigger false positives.

> **Scope:** pinning defends *static* tool-schema integrity, which can be checked exactly. It does not look at what a tool returns. The optional [tool result scan](security-model.md#tool-result-scan) (`inspection.tool_results`) checks `tools/call` replies for known patterns, as a best-effort filter that can be bypassed, so least-privilege scoping is still the main defence. (`mcpx scan` flags suspicious tool definitions, as a review aid; see [scanning](scanning.md).)
