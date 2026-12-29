# Site Launch Audit MCP

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

Free, read-only [Model Context Protocol](https://modelcontextprotocol.io) server for checking whether a public website is ready to launch: AI visibility, email authentication and HTTP security headers.

**It runs on your machine**, as a local stdio server with zero dependencies. The audit code is in this repository. There is no account, key or telemetry, and nothing is sent to us.

## Tools

| Tool | Input | What it checks |
| --- | --- | --- |
| `aeo_audit` | `url` | AI / LLM visibility, 14 checks: robots.txt AI crawlers, llms.txt, JSON-LD, sitemap, server-rendered text, meta tags. Score out of 100. |
| `email_auth_audit` | `domain` | SPF, DKIM, DMARC, MX, MTA-STS and BIMI. Score out of 100. |
| `security_headers_audit` | `url` | HSTS, CSP, clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, version disclosure, HTTPS redirect. Score out of 100. |
| `full_site_audit` | `url` | All three areas. Score out of 300. |

Each tool returns readable text plus structured content with the score, grade, every check and its fix. An area that cannot be scanned is reported as inconclusive and gets no score.

## Set up the local server

Requires Node.js 18+. The `npx` commands below also need git; see [without git](#without-git) otherwise.

### Claude Code

```bash
claude mcp add site-launch-audit -- npx --yes github:yfdcbigb/site-launch-audit-mcp
```

### Cursor

Add this to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global). Claude Desktop uses the same format in `claude_desktop_config.json`.

```json
{
  "mcpServers": {
    "site-launch-audit": {
      "command": "npx",
      "args": ["--yes", "github:yfdcbigb/site-launch-audit-mcp"]
    }
  }
}
```

### VS Code

Add this to `.vscode/mcp.json`:

```json
{
  "servers": {
    "site-launch-audit": {
      "type": "stdio",
      "command": "npx",
      "args": ["--yes", "github:yfdcbigb/site-launch-audit-mcp"]
    }
  }
}
```

### From a clone

There is nothing to install or build, and it starts faster than `npx`:

```bash
git clone https://github.com/yfdcbigb/site-launch-audit-mcp.git
claude mcp add site-launch-audit -- node "$PWD/site-launch-audit-mcp/bin/site-launch-audit-mcp.mjs"
```

In a JSON configuration, use `"command": "node"` and the absolute path of `bin/site-launch-audit-mcp.mjs` as the only argument.

### Without git

Replace `github:yfdcbigb/site-launch-audit-mcp` in any command above with the current source archive:

```
https://codeload.github.com/yfdcbigb/site-launch-audit-mcp/tar.gz/refs/heads/main
```

This package is not published on npm. Do not use a bare `npx site-launch-audit-mcp`: anyone could register that name. To pin a version you have reviewed, use `github:yfdcbigb/site-launch-audit-mcp#<commit-sha>`.

## Try it in a terminal

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"full_site_audit","arguments":{"url":"https://example.com"}}}' \
  | node bin/site-launch-audit-mcp.mjs
```

## What it contacts

- The audited site, with ordinary GET requests, and `mta-sts.<domain>` if the domain advertises MTA-STS.
- Your DNS resolver. If it returns no MX or TXT records, or a lookup fails, public DNS-over-HTTPS (Cloudflare, then Google) is asked as well.

Targets must be public. Other schemes, credentials in URLs, IP addresses, `localhost`, internal names and ports other than 80 and 443 are rejected, and so are names and redirects that lead to private or reserved addresses. Requests have time and size limits. Results quote text from the audited site, so clients should treat it as untrusted.

The audits are the engines of [aeo-fixer-cli](https://github.com/yfdcbigb/aeo-fixer-cli), [inboxfix-cli](https://github.com/yfdcbigb/inboxfix-cli) and [headerfix-cli](https://github.com/yfdcbigb/headerfix-cli), copied unmodified into [`vendor/`](vendor). Those repositories document how each score is calculated.

## Optional: hosted endpoint

If you cannot run a local process, we also host a remote server (Streamable HTTP) with the same four tools:

```
https://aeo-fixer.dafen5285.workers.dev/mcp
```

```bash
claude mcp add --transport http site-launch-audit https://aeo-fixer.dafen5285.workers.dev/mcp
```

For Cursor use `{ "url": "https://aeo-fixer.dafen5285.workers.dev/mcp" }`, and for VS Code `{ "type": "http", "url": "https://aeo-fixer.dafen5285.workers.dev/mcp" }`.

It differs from the local server:

- The sites you audit are sent to our service, which is not open source.
- Email and header audits use a different scoring scale, so scores differ from the local ones.
- It always audits the root of the domain; the local server audits the URL you give it.
- Results include links to hosted reports and to optional paid fix packs.

[`server.json`](server.json) is the MCP Registry metadata for this hosted endpoint. It does not describe the local server.

## Development

```bash
npm test
```

The tests run offline and talk to the server as a real subprocess. `node scripts/vendor.mjs` refreshes `vendor/` from sibling checkouts of the three CLI repositories.

## License

[MIT](LICENSE) © 2026 yfdcbigb
