// Protocol tests against a real subprocess. No network access is needed.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { VERSION, parseTarget } from "../bin/site-launch-audit-mcp.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const BIN = join(root, "bin/site-launch-audit-mcp.mjs");
const FIXTURE = join(root, "test/helpers/fixture-server.mjs");

/** Sends lines, closes stdin, and returns the parsed replies. Every stdout line must be JSON-RPC. */
function talk(lines, script = BIN) {
  const input = lines.map((l) => (typeof l === "string" ? l : JSON.stringify(l))).join("\n") + "\n";
  const child = spawnSync(process.execPath, [script], { input, encoding: "utf8", timeout: 20000 });
  assert.equal(child.status, 0, child.stderr);
  const replies = child.stdout.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  for (const r of replies.flat()) assert.equal(r.jsonrpc, "2.0");
  return { replies, stderr: child.stderr };
}
const req = (id, method, params) => ({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });
const call = (id, name, args) => req(id, "tools/call", { name, arguments: args });
const errorOf = (r) => [r.id, r.error?.code];

describe("protocol", () => {
  test("initialize, initialized, ping and tools/list", () => {
    const { replies, stderr } = talk([
      req(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }),
      { jsonrpc: "2.0", method: "notifications/initialized" },
      req("p", "ping"),
      req(3, "tools/list"),
    ]);
    assert.deepEqual(replies.map((r) => r.id), [1, "p", 3]);
    const [init, ping, list] = replies.map((r) => r.result);
    assert.equal(init.protocolVersion, "2025-06-18");
    assert.deepEqual(init.capabilities, { tools: { listChanged: false } });
    assert.deepEqual([init.serverInfo.name, init.serverInfo.version], ["site-launch-audit", VERSION]);
    assert.deepEqual(ping, {});
    assert.deepEqual(list.tools.map((t) => [t.name, t.inputSchema.required]), [
      ["aeo_audit", ["url"]], ["email_auth_audit", ["domain"]], ["security_headers_audit", ["url"]], ["full_site_audit", ["url"]]]);
    assert.ok(list.tools.every((t) => t.annotations.readOnlyHint === true && t.inputSchema.type === "object"));
    assert.equal(stderr, "");
  });
  test("offers its newest version for an unknown one", () => {
    assert.equal(talk([req(1, "initialize", { protocolVersion: "1999-01-01" })]).replies[0].result.protocolVersion, "2025-11-25");
  });
  test("reports malformed messages with the right codes", () => {
    const { replies } = talk(["{not json", "", "42", '{"id":1,"method":"ping"}', '{"jsonrpc":"2.0","id":null,"method":"ping"}', '{"jsonrpc":"2.0","id":4}',
      req(5, "no/such"), '{"jsonrpc":"2.0","id":6,"method":"ping","params":[1]}', '{"jsonrpc":"2.0","id":7,"result":{}}', '{"jsonrpc":"2.0","method":"unknown/notification"}']);
    assert.deepEqual(replies.map(errorOf), [[null, -32700], [null, -32600], [1, -32600], [null, -32600], [4, -32600], [5, -32601], [6, -32602]]);
  });
  test("reports invalid tool calls", () => {
    const { replies } = talk([call(1, "nope", {}), req(2, "tools/call", {}), call(3, "aeo_audit", {}), call(4, "aeo_audit", { url: 5 }), call(5, "aeo_audit", [])]);
    assert.deepEqual(replies.map(errorOf), [1, 2, 3, 4, 5].map((id) => [id, -32602]));
  });
  test("limits message size and recovers afterwards", () => {
    const { replies } = talk(["x".repeat(300000), req(2, "ping")]);
    assert.deepEqual([errorOf(replies[0]), replies[1].id], [[null, -32600], 2]);
  });
  test("answers batches", () => {
    const { replies } = talk([[req(1, "ping"), { jsonrpc: "2.0", method: "notifications/initialized" }, req(2, "ping")], "[]", Array(11).fill(req(1, "ping"))]);
    assert.deepEqual(replies.find(Array.isArray).map((r) => r.id), [1, 2]);
    assert.deepEqual(replies.filter((r) => !Array.isArray(r)).map(errorOf), [[null, -32600], [null, -32600]]);
  });
  test("answers while stdin stays open, with messages split across chunks", async () => {
    const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "inherit"] });
    const reply = new Promise((resolve) => { let s = ""; child.stdout.on("data", (d) => { s += d; if (s.endsWith("\n")) resolve(JSON.parse(s)); }); });
    const bytes = Buffer.from(JSON.stringify(req("caf\u00e9", "ping")) + "\r\n");
    const cut = bytes.indexOf(0xc3) + 1; // inside the two-byte character
    child.stdin.write(bytes.subarray(0, cut));
    setTimeout(() => child.stdin.write(bytes.subarray(cut)), 50);
    assert.equal((await reply).id, "caf\u00e9");
    child.stdin.end();
    assert.equal(await new Promise((resolve) => child.on("exit", resolve)), 0);
  });
});

describe("target validation", () => {
  const BAD = ["", "localhost", "http://localhost:3000", "127.0.0.1", "http://0x7f.1", "10.0.0.1", "8.8.8.8", "http://[::1]/", "169.254.169.254", "a.local", "db.internal",
    "https://user:pw@good.test", "ftp://good.test", "file:///etc/passwd", "javascript:alert(1)", "good.test:8080", "singleword", "x".repeat(3000)];
  test("internal and invalid targets are tool errors for every tool", () => {
    for (const [tool, arg] of [["aeo_audit", "url"], ["email_auth_audit", "domain"], ["security_headers_audit", "url"], ["full_site_audit", "url"]]) {
      const { replies, stderr } = talk(BAD.map((t, i) => call(i, tool, { [arg]: t })), FIXTURE);
      assert.equal(replies.length, BAD.length);
      for (const r of replies) assert.deepEqual([r.result.isError, /^Invalid input: /.test(r.result.content[0].text)], [true, true], tool + " " + BAD[r.id].slice(0, 40));
      assert.doesNotMatch(stderr, /REQUEST/);
    }
  });
  test("accepts URLs and bare domains", () => {
    assert.deepEqual(parseTarget(" www.Good.test/a?b#c "), { url: "https://www.good.test/a?b", domain: "good.test" });
  });
});

describe("tool calls with canned network answers", () => {
  const one = (name, args) => { const r = talk([call(1, name, args)], FIXTURE); return { ...r.replies[0].result, stderr: r.stderr }; };

  test("aeo_audit", () => {
    const r = one("aeo_audit", { url: "https://good.test" });
    const s = r.structuredContent;
    assert.deepEqual([r.isError, s.tool, s.engine, s.status, s.domain, s.maxScore, s.checks.length], [false, "aeo_audit", "local", "scored", "good.test", 100, 14]);
    assert.equal(s.checks.reduce((n, c) => n + c.points, 0), s.score);
    assert.match(r.content[0].text, new RegExp("Score: " + s.score + "/100"));
    assert.ok(s.findings.some((f) => f.startsWith("/llms.txt")));
    assert.ok(!r.content[0].text.includes("\u001b"));
  });
  test("email_auth_audit accepts a domain, a URL or an address", () => {
    for (const domain of ["good.test", "https://www.good.test/x", "me@good.test"]) {
      const s = one("email_auth_audit", { domain }).structuredContent;
      assert.deepEqual([s.status, s.domain, s.score], ["scored", "good.test", 80], domain);
    }
  });
  test("security_headers_audit, using the alias argument", () => {
    const s = one("security_headers_audit", { domain: "good.test" }).structuredContent;
    assert.deepEqual([s.status, s.score, s.grade], ["scored", 20 + 10 + 5 + 5, "F"]);
  });
  test("full_site_audit adds up the three areas", () => {
    const s = one("full_site_audit", { url: "good.test" }).structuredContent;
    assert.deepEqual([s.status, s.maxScore, s.pillarsScored, Object.keys(s.pillars)], ["scored", 300, 3, ["aeo", "inbox", "headers"]]);
    assert.equal(s.totalScore, s.pillars.aeo.score + 80 + 40);
  });
  test("areas that fail are inconclusive and left out of the total", () => {
    const r = one("full_site_audit", { url: "down.test" });
    const s = r.structuredContent;
    assert.deepEqual([r.isError, s.pillars.aeo.status, s.pillars.aeo.score, s.pillars.headers.status], [false, "inconclusive", null, "inconclusive"]);
    assert.equal(s.maxScoredPossible, s.pillarsScored * 100);
  });
  test("redirects to internal addresses are not followed", () => {
    for (const tool of ["aeo_audit", "security_headers_audit"]) {
      const r = one(tool, { url: "https://evil.test" });
      assert.deepEqual([r.structuredContent.status, r.structuredContent.score], ["inconclusive", null]);
      assert.doesNotMatch(r.stderr, /REQUEST http:\/\/(169|127)/);
    }
  });
  test("contacts only the audited site, never a hosted service", () => {
    const hosts = [...one("full_site_audit", { url: "good.test" }).stderr.matchAll(/REQUEST (\S+)/g)].map((m) => new URL(m[1]).hostname);
    assert.deepEqual([...new Set(hosts)], ["good.test"]);
  });
  test("pending calls are answered after stdin closes, up to many at once", () => {
    const { replies } = talk(Array.from({ length: 12 }, (_, i) => call(i, "security_headers_audit", { url: "good.test" })), FIXTURE);
    assert.deepEqual(replies.map((r) => r.id).sort((a, b) => a - b), Array.from({ length: 12 }, (_, i) => i));
  });
});

describe("executable and package", () => {
  test("--version, --help, unknown arguments and symlinks", () => {
    const run = (file, ...args) => spawnSync(process.execPath, [file, ...args], { encoding: "utf8", input: "" });
    assert.equal(run(BIN, "--version").stdout.trim(), VERSION);
    assert.match(run(BIN, "--help").stdout, /stdio MCP server/);
    assert.deepEqual([run(BIN, "--nope").status, run(BIN, "--nope").stdout], [2, ""]);
    const dir = mkdtempSync(join(tmpdir(), "sla-"));
    try {
      symlinkSync(BIN, join(dir, "site-launch-audit-mcp"));
      assert.equal(run(join(dir, "site-launch-audit-mcp"), "--version").stdout.trim(), VERSION);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  test("package.json has this version and no dependencies", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    assert.deepEqual([pkg.version, pkg.dependencies], [VERSION, undefined]);
  });
});
