# Site Launch Audit MCP

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-yfdcbigb-site-launch-audit-mcp-993de796/badge.svg)](https://www.tensorblock.co/mcp/servers/github-yfdcbigb-site-launch-audit-mcp-993de796)

Free, read-only [Model Context Protocol](https://modelcontextprotocol.io) server for checking whether a public website is ready to launch.

Remote endpoint (Streamable HTTP):

```
https://aeo-fixer.dafen5285.workers.dev/mcp
```

Registry name: `io.github.yfdcbigb/site-launch-audit`

## Tools

All tools are read-only. They scan a public URL or domain and return a score, the concrete gaps, and links to the matching fix packs.

| Tool | Input | What it checks |
| --- | --- | --- |
| `aeo_audit` | `url` | AI / LLM visibility: robots.txt AI crawlers, llms.txt, JSON-LD, sitemap.xml, meta. Score out of 100. |
| `email_auth_audit` | `domain` | SPF, DKIM, DMARC, and MX via DNS-over-HTTPS. Score out of 100. |
| `security_headers_audit` | `url` | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. Score out of 100. |
| `full_site_audit` | `url` | All three areas. Score out of 300, plus a shareable report at `https://aeo-fixer.dafen5285.workers.dev/full-audit?url=...`. |

Private, loopback, and non-HTTP targets are rejected.

## Claude Code

```bash
claude mcp add --transport http site-launch-audit https://aeo-fixer.dafen5285.workers.dev/mcp
```

## Cursor

Add this to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "site-launch-audit": {
      "url": "https://aeo-fixer.dafen5285.workers.dev/mcp"
    }
  }
}
```

## VS Code

Add this to `.vscode/mcp.json`:

```json
{
  "servers": {
    "site-launch-audit": {
      "type": "http",
      "url": "https://aeo-fixer.dafen5285.workers.dev/mcp"
    }
  }
}
```

## Try it with curl

```bash
curl -sS https://aeo-fixer.dafen5285.workers.dev/mcp \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"full_site_audit","arguments":{"url":"https://example.com"}}}'
```

## Related

- Full 3-pillar audit: https://aeo-fixer.dafen5285.workers.dev/full-audit
- AEO Fixer: https://aeo-fixer.dafen5285.workers.dev
- InboxFix: https://inboxfix.dafen5285.workers.dev
- HeaderFix: https://headerfix.dafen5285.workers.dev

## License

MIT
