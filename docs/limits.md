# Status and limits

mcpx is a 0.x project, and defaults can still change between releases: 0.4.0 tightened several (see the [CHANGELOG](https://github.com/rohitgollarahalli/mcpx/blob/main/CHANGELOG.md) intro for 0.4.0 and "Upgrading from 0.3.x"). These are the limits to know before you rely on mcpx:

- **No sandboxing.** mcpx is a network gateway, not a runtime. It does not isolate or sandbox your MCP servers ([security model](security-model.md#non-goals-by-design)). A stdio server runs as a child process of mcpx and by default gets mcpx's whole environment; set `inherit_env: false` to change that ([configuration](configuration.md#stdio-child-environment)).
- **A clean scan is not proof.** `mcpx scan` flags suspicious tool definitions with fixed rules, so a clean result does not mean a server is safe ([security model](security-model.md#non-goals-by-design)).
- **Output filtering matches known patterns only.** The opt-in tool result scan is a best-effort filter with no LLM. A paraphrase, another language, a homoglyph spelling or an instruction split over several results gets through ([security model](security-model.md#tool-result-scan)).
- **Pinning does not catch a tool that is bad on first sight.** If a tool is malicious the first time mcpx sees it, pinning pins it as it is. The gateway's baseline is kept in memory and is lost on restart ([security model](security-model.md#non-goals-by-design)).
- **A scan starts your servers.** `mcpx scan` starts every stdio server it lists, just as your client would, and connects to every http server, so only scan configs you would run anyway ([scanning](scanning.md)).
