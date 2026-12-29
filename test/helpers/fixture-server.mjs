// The real server with canned network answers, for offline tests of complete tool calls.
import { serve } from "../../bin/site-launch-audit-mcp.mjs";

const PAGE = "<!doctype html><html lang=\"en\"><head><title>Good Test \u001b[31m site for testing</title></head><body><h1>Hi</h1></body></html>";
const headers = { "x-content-type-options": "nosniff", "strict-transport-security": "max-age=63072000; includeSubDomains" };
const pages = {
  "https://good.test/": { status: 200, headers, body: PAGE },
  "https://good.test/robots.txt": { status: 200, body: "User-agent: GPTBot\nDisallow: /\n" },
  "http://good.test/": { status: 301, headers: { location: "https://good.test/" } },
  "https://evil.test/": { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } },
  "http://evil.test/": { status: 302, headers: { location: "http://127.0.0.1/" } },
};
const fetchImpl = async (url) => {
  process.stderr.write("REQUEST " + url + "\n");
  if (new URL(url).hostname === "down.test") throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } });
  const page = pages[url] ?? { status: 404 };
  return new Response(page.body ?? null, { status: page.status, headers: page.headers ?? {} });
};
const missing = () => { throw Object.assign(new Error("no data"), { code: "ENODATA" }); };
const resolver = {
  resolveMx: async (name) => (name === "good.test" ? [{ priority: 1, exchange: "aspmx.l.google.com" }] : missing()),
  resolveTxt: async (name) => ({ "good.test": [["v=spf1 -all"]], "_dmarc.good.test": [["v=DMARC1; p=reject; rua=mailto:a@good.test"]] }[name] ?? missing()),
  resolveCname: async () => missing(),
};
console.log = console.error; // a stray log must not be able to corrupt the protocol
await serve({ deps: { fetchImpl, resolver, dohResolver: resolver } });
