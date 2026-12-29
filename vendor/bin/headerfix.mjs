#!/usr/bin/env node
// headerfix-cli — free HTTP security headers checker (MIT)
// Zero dependencies. Node.js 18+.
import process from "node:process";
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { assertPublicUrl, publicFetch } from "../lib/safe-fetch.mjs";

export const VERSION = "1.1.0";
const SITE = "https://headerfix.dafen5285.workers.dev";
const BUNDLE = "https://aeo-fixer.dafen5285.workers.dev/full-audit";
const USER_AGENT = "headerfix-cli/" + VERSION + " (+https://github.com/yfdcbigb/headerfix-cli)";

export const DEFAULT_TIMEOUT = 10000;
const MAX_REDIRECTS = 10;
const HSTS_MIN = 15552000; // 180 days
const HSTS_GOOD = 31536000; // 1 year

const HELP = "headerfix-cli v" + VERSION + " — free HTTP security headers checker\n\n" +
  "Usage:\n" +
  "  npx --yes github:yfdcbigb/headerfix-cli <url> [options]\n" +
  "  node bin/headerfix.mjs <url> [options]\n\n" +
  "The check runs locally and requests only the site you name.\n\n" +
  "Options:\n" +
  "  --json                 Print the full report as JSON\n" +
  "  --fail-under <n>       Exit with code 1 if the score is below <n>, 0-100 (CI/CD gate)\n" +
  "  --timeout <ms>         Timeout per HTTP request (default " + DEFAULT_TIMEOUT + ")\n" +
  "  --no-color             Disable ANSI colors (also respects NO_COLOR)\n" +
  "  -h, --help             Show this help\n" +
  "  -v, --version          Show version\n\n" +
  "Examples:\n" +
  "  node bin/headerfix.mjs https://example.com\n" +
  "  node bin/headerfix.mjs example.com --json\n" +
  "  node bin/headerfix.mjs https://example.com --fail-under 80\n\n" +
  "Exit codes: 0 ok, 1 score below --fail-under, 2 bad arguments or the URL could not be fetched\n\n" +
  "Source and issues: https://github.com/yfdcbigb/headerfix-cli\n" +
  "Optional paid security header config pack ($19): " + SITE + "\n";

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

export function parseArgs(argv) {
  const opts = { json: false, failUnder: null, timeout: DEFAULT_TIMEOUT, color: true, help: false, version: false, target: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    const name = eq === -1 ? a : a.slice(0, eq);
    if (name === "--fail-under" || name === "--timeout") {
      const v = eq === -1 ? argv[++i] : a.slice(eq + 1);
      const n = v === undefined || v.trim() === "" ? NaN : Number(v);
      if (name === "--fail-under") {
        if (!Number.isFinite(n) || n < 0 || n > 100) throw new Error("--fail-under requires a number between 0 and 100");
        opts.failUnder = n;
      } else {
        if (!Number.isInteger(n) || n < 1 || n > 600000) throw new Error("--timeout requires a whole number of milliseconds between 1 and 600000");
        opts.timeout = n;
      }
    } else if (a === "--json") opts.json = true;
    else if (a === "--no-color") opts.color = false;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a.startsWith("-")) throw new Error("Unknown option: " + a);
    else if (opts.target === null) opts.target = a;
    else throw new Error("Unexpected argument: " + a);
  }
  return opts;
}

/** Bare domains become https://. Only http(s) URLs without credentials are accepted. */
export function normalizeUrl(input) {
  const raw = String(input ?? "").trim();
  const text = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw;
  let url;
  try { url = new URL(text); } catch { throw new Error("Not a valid URL: " + (raw || "(empty)")); }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only http:// and https:// URLs are supported");
  if (url.username || url.password) throw new Error("URLs with embedded credentials are not supported");
  url.hash = "";
  return url.href;
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

function describeFetchError(e) {
  if (e?.name === "TimeoutError") return "request timed out";
  const cause = e?.cause;
  const code = cause?.code ?? cause?.errors?.[0]?.code;
  const known = {
    ENOTFOUND: "domain not found",
    EAI_AGAIN: "DNS lookup failed",
    ECONNREFUSED: "connection refused",
    ECONNRESET: "connection reset",
    CERT_HAS_EXPIRED: "TLS certificate has expired",
    DEPTH_ZERO_SELF_SIGNED_CERT: "self-signed TLS certificate",
    ERR_TLS_CERT_ALTNAME_INVALID: "TLS certificate does not match the host name",
    UND_ERR_CONNECT_TIMEOUT: "connection timed out",
  };
  return (known[code] ? known[code] + " (" + code + ")" : code) || cause?.message || e?.message || "request failed";
}

async function request(url, { fetchImpl = fetch, timeout = DEFAULT_TIMEOUT, signal } = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(Object.assign(new Error("request timed out"), { name: "TimeoutError" })), timeout);
  const cancel = () => ctl.abort();
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    const res = await fetchImpl(url, {
      redirect: "manual",
      headers: { "user-agent": USER_AGENT, accept: "text/html,application/xhtml+xml,*/*;q=0.8" },
      signal: ctl.signal,
    });
    await res.body?.cancel().catch(() => {}); // only the headers matter
    return res;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
  }
}

/** Follows redirects by hand so every hop can be reported. */
export async function fetchChain(startUrl, net) {
  const redirectChain = [];
  let url = startUrl;
  for (;;) {
    let res;
    try { res = await request(url, net); }
    catch (e) { throw new Error("Could not fetch " + url + ": " + describeFetchError(e)); }
    const location = res.headers.get("location");
    if (!REDIRECT_CODES.has(res.status) || !location) {
      return { finalUrl: url, status: res.status, headers: res.headers, redirectChain };
    }
    let next;
    try { next = new URL(location, url); } catch { throw new Error("Invalid redirect from " + url + ": " + location); }
    if (next.protocol !== "https:" && next.protocol !== "http:") throw new Error("Unsupported redirect from " + url + " to " + next.protocol);
    next.hash = "";
    redirectChain.push({ url, status: res.status, location: next.href });
    if (redirectChain.length > MAX_REDIRECTS) throw new Error("Too many redirects (more than " + MAX_REDIRECTS + ") from " + startUrl);
    url = next.href;
  }
}

/** Requests http://<host>/ once, without following redirects. */
export async function probeHttp(hostname, net) {
  const url = "http://" + hostname + "/";
  try {
    const res = await request(url, net);
    const raw = res.headers.get("location");
    let location = null;
    if (raw) { try { location = new URL(raw, url).href; } catch { /* unusable Location counts as none */ } }
    return { status: res.status, location, error: null, refused: false };
  } catch (e) {
    const code = e?.cause?.code ?? e?.cause?.errors?.[0]?.code;
    return { status: null, location: null, error: describeFetchError(e), refused: code === "ECONNREFUSED" };
  }
}

// ---------------------------------------------------------------------------
// Header parsing (pure)
// ---------------------------------------------------------------------------

/** Accepts a Headers instance or a plain object with any key casing. */
export function toHeaders(headers) {
  return headers instanceof Headers ? headers : new Headers(headers);
}

export function parseHsts(value) {
  const out = { maxAge: null, includeSubDomains: false, preload: false };
  // Only the first header field counts (RFC 6797 section 8.1); fetch joins repeats with ", ".
  for (const part of value.split(",")[0].split(";")) {
    const [name, ...rest] = part.split("=");
    const key = name.trim().toLowerCase();
    if (key === "max-age" && out.maxAge === null) {
      const digits = /^"?(\d+)"?$/.exec(rest.join("=").trim());
      if (digits) out.maxAge = Number(digits[1]);
    } else if (key === "includesubdomains") out.includeSubDomains = true;
    else if (key === "preload") out.preload = true;
  }
  return out;
}

/** Returns one { directive: [sources] } map per policy; repeated headers are comma-joined. */
export function parseCsp(value) {
  return value.split(",").map((policy) => {
    const directives = {};
    for (const part of policy.split(";")) {
      const [name, ...sources] = part.trim().split(/\s+/);
      const key = name.toLowerCase();
      if (key && !(key in directives)) directives[key] = sources;
    }
    return directives;
  }).filter((d) => Object.keys(d).length);
}

function analyzePolicy(d) {
  const base = d["script-src"] ?? d["default-src"];
  const lists = [base, d["script-src-elem"], d["script-src-attr"]].filter(Boolean).map((l) => l.map((s) => s.toLowerCase()));
  if (!base) return { restrictsScripts: false, unsafeInline: true, unsafeEval: true, wildcards: ["*"] };
  const strictDynamic = (l) => l.includes("'strict-dynamic'");
  // Browsers ignore 'unsafe-inline' next to a nonce, hash or 'strict-dynamic'.
  const inline = (l) => l.includes("'unsafe-inline'") && !strictDynamic(l) && !l.some((s) => /^'(?:nonce|sha256|sha384|sha512)-/.test(s));
  return {
    restrictsScripts: true,
    unsafeInline: lists.some(inline),
    unsafeEval: lists[0].includes("'unsafe-eval'"),
    // 'strict-dynamic' also makes browsers ignore host and scheme sources.
    wildcards: [...new Set(lists.filter((l) => !strictDynamic(l)).flat().filter((s) => ["*", "http:", "https:", "data:"].includes(s)))],
  };
}

/** All policies are enforced together, so a weakness only counts if every policy allows it. */
export function analyzeCsp(value) {
  const policies = parseCsp(value);
  const results = policies.map(analyzePolicy);
  const weakest = results.every((r) => r.wildcards.length) ? results.find((r) => r.restrictsScripts) ?? results[0] : null;
  return {
    valid: policies.length > 0,
    restrictsScripts: results.some((r) => r.restrictsScripts),
    unsafeInline: results.every((r) => r.unsafeInline),
    unsafeEval: results.every((r) => r.unsafeEval),
    wildcards: weakest ? weakest.wildcards : [],
    missing: [
      ...(policies.some((d) => d["object-src"] ?? d["default-src"]) ? [] : ["object-src"]),
      ...(policies.some((d) => d["base-uri"]) ? [] : ["base-uri"]),
    ],
  };
}

const leaksVersion = (server) =>
  /[a-z][\w.-]*\/v?\d+(?:\.\d+)*(?![a-z0-9])/i.test(server) || /\b\d+\.\d+(?:\.\d+)*\b/.test(server);

// ---------------------------------------------------------------------------
// Checks (pure): each takes a Headers instance plus request metadata
// ---------------------------------------------------------------------------

const check = (id, label, status, points, maxPoints, detail, fix = null) => ({ id, label, status, points, maxPoints, detail, fix });

export function checkHsts(h, { finalUrl }) {
  const C = (...rest) => check("hsts", "Strict-Transport-Security", ...rest);
  const recommended = "Strict-Transport-Security: max-age=31536000; includeSubDomains";
  const value = h.get("strict-transport-security");
  if (finalUrl.startsWith("http:")) {
    return C("fail", 0, 20, (value ? "Header sent, but" : "Missing, and") + " the final URL is plain HTTP, where browsers ignore HSTS", "Serve the site over HTTPS, then send " + recommended);
  }
  if (!value) return C("fail", 0, 20, "Missing", "Send " + recommended);
  const { maxAge, includeSubDomains, preload } = parseHsts(value);
  if (maxAge === null) return C("fail", 0, 20, "No valid max-age, so browsers ignore the header", "Send " + recommended);
  if (maxAge === 0) return C("fail", 0, 20, "max-age=0 switches HSTS off", "Send " + recommended);
  const agePoints = maxAge >= HSTS_GOOD ? 15 : maxAge >= HSTS_MIN ? 12 : 5;
  const detail = "max-age=" + maxAge + " (" + Math.floor(maxAge / 86400) + " days)" +
    (includeSubDomains ? ", includeSubDomains" : ", no includeSubDomains") + (preload ? ", preload" : "");
  const fixes = [];
  if (maxAge < HSTS_GOOD) fixes.push("raise max-age to at least 31536000 (1 year)");
  if (!includeSubDomains) fixes.push("add includeSubDomains once every subdomain supports HTTPS");
  const fix = fixes.length ? fixes.join("; ").replace(/^./, (x) => x.toUpperCase()) + "." : null;
  return C(maxAge < HSTS_MIN || !includeSubDomains ? "warn" : "pass", agePoints + (includeSubDomains ? 5 : 0), 20, detail, fix);
}

export function checkCsp(h) {
  const C = (...rest) => check("csp", "Content-Security-Policy", ...rest);
  const starter = "Start with Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self', then enforce it.";
  const csp = analyzeCsp(h.get("content-security-policy") ?? "");
  if (!csp.valid) {
    if (h.get("content-security-policy-report-only")) {
      return C("warn", 5, 25, "Report-only: violations are logged but not blocked", "Send the same policy as Content-Security-Policy once the reports are clean.");
    }
    return C("fail", 0, 25, "Missing", starter);
  }
  const note = csp.missing.length ? " (note: " + csp.missing.join(" and ") + " not set)" : "";
  if (!csp.restrictsScripts) {
    return C("warn", 10, 25, "Present, but has no script-src or default-src, so scripts are unrestricted" + note, "Add a script-src (or default-src) directive, ideally with nonces or hashes.");
  }
  const problems = [], fixes = [];
  if (csp.unsafeInline) { problems.push("'unsafe-inline'"); fixes.push("replace 'unsafe-inline' with nonces or hashes"); }
  if (csp.unsafeEval) { problems.push("'unsafe-eval'"); fixes.push("remove 'unsafe-eval'"); }
  if (csp.wildcards.length) { problems.push("wildcard source " + csp.wildcards.join(" ")); fixes.push("list exact script hosts instead of " + csp.wildcards.join(" ")); }
  const points = 10 + (csp.unsafeInline ? 0 : 7) + (csp.unsafeEval ? 0 : 3) + (csp.wildcards.length ? 0 : 5);
  if (problems.length) {
    return C("warn", points, 25, "Scripts allow " + problems.join(", ") + note, "In script-src: " + fixes.join("; ") + ".");
  }
  return C("pass", points, 25, "Enforced, no unsafe script sources" + note);
}

export function checkFrames(h) {
  const C = (...rest) => check("frame-protection", "Clickjacking protection", ...rest);
  const fix = "Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).";
  const ancestors = parseCsp(h.get("content-security-policy") ?? "").map((d) => d["frame-ancestors"]).filter(Boolean);
  if (ancestors.length) { // browsers ignore X-Frame-Options when frame-ancestors is present
    const open = (list) => list.some((s) => ["*", "http:", "https:"].includes(s.toLowerCase()));
    if (ancestors.every(open)) return C("warn", 5, 15, "frame-ancestors " + ancestors[0].join(" ") + " allows any site to frame this page", fix);
    const list = ancestors.find((l) => !open(l));
    const shown = list.length > 4 ? list.slice(0, 4).join(" ") + " +" + (list.length - 4) + " more" : list.join(" ") || "'none'";
    return C("pass", 15, 15, "CSP frame-ancestors " + shown);
  }
  const xfo = h.get("x-frame-options");
  if (!xfo) return C("fail", 0, 15, "No X-Frame-Options and no CSP frame-ancestors", fix);
  const values = xfo.split(",").map((v) => v.trim().toUpperCase());
  if (values.every((v) => v === "DENY" || v === "SAMEORIGIN")) return C("pass", 15, 15, "X-Frame-Options: " + [...new Set(values)].join(", "));
  return C("fail", 0, 15, "X-Frame-Options: " + xfo + " is not supported by modern browsers", fix);
}

export function checkNosniff(h) {
  const C = (...rest) => check("x-content-type-options", "X-Content-Type-Options", ...rest);
  const value = h.get("x-content-type-options");
  if (value && value.split(",")[0].trim().toLowerCase() === "nosniff") return C("pass", 10, 10, "nosniff");
  return C("fail", 0, 10, value ? 'Invalid value "' + value + '"' : "Missing", "Send X-Content-Type-Options: nosniff");
}

const STRONG_REFERRER = ["no-referrer", "same-origin", "origin", "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin"];
const WEAK_REFERRER = ["unsafe-url", "no-referrer-when-downgrade"];

export function checkReferrer(h) {
  const C = (...rest) => check("referrer-policy", "Referrer-Policy", ...rest);
  const fix = "Send Referrer-Policy: strict-origin-when-cross-origin";
  const value = h.get("referrer-policy");
  if (!value) return C("warn", 0, 10, "Missing (behavior is left to browser defaults)", fix);
  // Browsers use the last value they recognise.
  const policy = value.split(",").map((v) => v.trim().toLowerCase()).filter((v) => STRONG_REFERRER.includes(v) || WEAK_REFERRER.includes(v)).pop();
  if (!policy) return C("warn", 0, 10, 'Invalid value "' + value + '"', fix);
  if (WEAK_REFERRER.includes(policy)) return C("warn", 4, 10, policy + " leaks full URLs to other sites", fix);
  return C("pass", 10, 10, policy);
}

export function checkPermissions(h) {
  const C = (...rest) => check("permissions-policy", "Permissions-Policy", ...rest);
  const fix = "Send Permissions-Policy: camera=(), microphone=(), geolocation=() (allow only what you use).";
  const value = h.get("permissions-policy");
  if (value && value.trim()) {
    const n = value.split(",").filter((v) => v.includes("=")).length;
    if (!n) return C("warn", 0, 10, "Present, but contains no valid directive", fix);
    return C("pass", 10, 10, n + " feature" + (n > 1 ? "s" : "") + " configured");
  }
  if (h.get("feature-policy")) return C("warn", 4, 10, "Only the deprecated Feature-Policy header is sent", fix);
  return C("warn", 0, 10, "Missing", fix);
}

export function checkLeaks(h) {
  const C = (...rest) => check("info-leak", "Version disclosure", ...rest);
  const leaks = [];
  const server = h.get("server");
  if (server && leaksVersion(server)) leaks.push("Server: " + server);
  for (const name of ["X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]) {
    const value = h.get(name);
    if (value) leaks.push(name + ": " + value);
  }
  if (leaks.length) return C("warn", 0, 5, leaks.join("; "), "Remove these headers, or strip the version, at your server or CDN.");
  return C("pass", 5, 5, "No software versions exposed" + (server ? " (Server: " + server + ")" : ""));
}

export function checkHttpsRedirect({ httpProbe: p, host }) {
  const C = (...rest) => check("https-redirect", "HTTP to HTTPS redirect", ...rest);
  const fix = "Redirect every http:// request to https:// with a 301 or 308.";
  const from = "http://" + host + "/";
  if (p.refused) return C("info", 5, 5, "Port 80 is closed, so nothing is served over plain HTTP", "Optionally open port 80 just to redirect visitors to https://.");
  if (p.error) return C("warn", 0, 5, from + " could not be checked: " + p.error, "Make sure " + from + " answers with a redirect to https://.");
  if ([301, 302, 307, 308].includes(p.status) && p.location) {
    if (p.location.startsWith("https:")) return C("pass", 5, 5, "HTTP " + p.status + " to " + p.location);
    return C("warn", 2, 5, "HTTP " + p.status + " to " + p.location + " (not HTTPS on the first hop)", "Redirect straight to https:// on the first hop.");
  }
  return C("fail", 0, 5, from + " answers HTTP " + p.status + " without redirecting to HTTPS", fix);
}

// ---------------------------------------------------------------------------
// Report (pure)
// ---------------------------------------------------------------------------

export function gradeFor(score) {
  return score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
}

export function scoreChecks(checks) {
  return Math.max(0, Math.min(100, checks.reduce((sum, ch) => sum + ch.points, 0)));
}

/** meta: { url, finalUrl, status, redirectChain, httpProbe } */
export function evaluate(headers, meta) {
  const h = toHeaders(headers);
  const { url, finalUrl, status, redirectChain = [], httpProbe } = meta;
  const checks = [
    checkHsts(h, { finalUrl }),
    checkCsp(h),
    checkFrames(h),
    checkNosniff(h),
    checkReferrer(h),
    checkPermissions(h),
    checkLeaks(h),
    checkHttpsRedirect({ httpProbe, host: new URL(url).hostname }),
  ];
  const score = scoreChecks(checks);
  const count = (s) => checks.filter((ch) => ch.status === s).length;
  return {
    ok: true,
    tool: "headerfix-cli",
    version: VERSION,
    url,
    finalUrl,
    status,
    redirectChain,
    score,
    grade: gradeFor(score),
    summary: { passed: count("pass"), warnings: count("warn"), failed: count("fail"), info: count("info") },
    note: status >= 400 ? "The server answered HTTP " + status + "; error pages often carry different headers than the real site." : null,
    checks,
  };
}

/** Fetches and grades one public URL. Internal targets are refused, on every redirect hop too. */
export async function audit(target, { fetchImpl = publicFetch, timeout = DEFAULT_TIMEOUT, signal } = {}) {
  const url = normalizeUrl(target);
  const guarded = async (input, init) => { assertPublicUrl(input); return fetchImpl(input, init); };
  const net = { fetchImpl: guarded, timeout, signal };
  const [page, httpProbe] = await Promise.all([fetchChain(url, net), probeHttp(new URL(url).hostname, net)]);
  return evaluate(page.headers, { url, ...page, httpProbe });
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

// Header values are untrusted: strip control characters so they cannot drive the terminal.
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
const shorten = (s) => (s.length > 160 ? s.slice(0, 159) + "…" : s); // --json keeps the full text

export function formatReport(r, useColor = false) {
  const c = (code) => (s) => (useColor ? "\x1b[" + code + "m" + s + "\x1b[0m" : s);
  const bold = c("1"), dim = c("2"), green = c("32"), yellow = c("33"), red = c("31"), cyan = c("36"), blue = c("34");
  const col = r.score >= 80 ? green : r.score >= 60 ? yellow : red;
  const icon = { pass: green("✔"), warn: yellow("▲"), fail: red("✖"), info: blue("ℹ") };
  const filled = Math.round(r.score / 5);
  const width = Math.max(...r.checks.map((ch) => ch.label.length));
  const lines = [
    bold("HeaderFix") + dim(" · HTTP Security Headers · v" + VERSION),
    dim("─".repeat(64)),
    "URL:    " + cyan(clean(r.finalUrl)) + dim("  (HTTP " + r.status + ")"),
  ];
  for (const hop of r.redirectChain) lines.push(dim("        " + hop.status + " " + clean(hop.url) + " → " + clean(hop.location)));
  lines.push(
    "Score:  " + col(bold(r.score + "/100")) + "  " + col("█".repeat(filled) + "░".repeat(20 - filled)) + "  Grade " + col(bold(r.grade)),
    "Checks: " + green(r.summary.passed + " passed") + " · " + yellow(r.summary.warnings + (r.summary.warnings === 1 ? " warning" : " warnings")) + " · " + red(r.summary.failed + " failed") +
      (r.summary.info ? dim(" · " + r.summary.info + " info") : ""),
  );
  if (r.note) lines.push(yellow("Note:   ") + r.note);
  lines.push("", bold("Checks") + dim(" (points earned / available)"));
  for (const ch of r.checks) {
    lines.push("  " + icon[ch.status] + " " + ch.label.padEnd(width) + "  " + dim((ch.points + "/" + ch.maxPoints).padStart(5)) + "  " + shorten(clean(ch.detail)));
    if (ch.fix) lines.push("      " + cyan(ch.status === "info" || ch.status === "pass" ? "Tip: " : "Fix: ") + clean(ch.fix));
  }
  lines.push(
    "",
    bold("Next step"),
    "  Optional $19 security header config pack for 5 platforms (Cloudflare, Netlify, Vercel, Nginx, Apache): " + cyan(SITE),
    "  Or the $39 3-in-1 bundle (AEO + email + security headers): " + cyan(BUNDLE),
  );
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

/** Runs the CLI and returns the exit code. Dependencies are injectable for tests. */
export async function run(argv, deps = {}) {
  const env = deps.env ?? process.env;
  const out = deps.out ?? ((s) => process.stdout.write(s + "\n"));
  const err = deps.err ?? ((s) => process.stderr.write(s + "\n"));
  const isTTY = deps.isTTY ?? Boolean(process.stdout.isTTY);

  let opts;
  try { opts = parseArgs(argv); }
  catch (e) { err("Error: " + e.message + "\n\n" + HELP); return 2; }
  if (opts.help) { out(HELP); return 0; }
  if (opts.version) { out(VERSION); return 0; }
  if (opts.target === null) { err(HELP); return 2; }

  const useColor = opts.color && isTTY && !env.NO_COLOR && env.TERM !== "dumb";
  const abort = new AbortController();
  let url = null;
  try {
    url = normalizeUrl(opts.target);
    const report = await audit(url, { fetchImpl: deps.fetchImpl, timeout: opts.timeout, signal: abort.signal });
    out(opts.json ? JSON.stringify(report, null, 2) : formatReport(report, useColor));
    if (opts.failUnder !== null && report.score < opts.failUnder) {
      const message = "Gate failed: score " + report.score + " is below --fail-under " + opts.failUnder;
      if (opts.json) err(message);
      else out("\n" + (useColor ? "\x1b[31m" + message + "\x1b[0m" : message));
      return 1;
    }
    return 0;
  } catch (e) {
    const message = e?.message ?? String(e);
    if (opts.json) out(JSON.stringify({ ok: false, tool: "headerfix-cli", version: VERSION, url, error: message }, null, 2));
    else err("Error: " + clean(message));
    return 2;
  } finally {
    abort.abort(); // a failed page fetch must not leave the port 80 probe running
  }
}

function isMain() {
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } // realpath: npx runs a symlink
  catch { return false; }
}

if (isMain()) {
  process.stdout.on("error", () => process.exit()); // reader went away, e.g. "| head"
  process.exitCode = await run(process.argv.slice(2));
  // Exit once output is flushed: a pending connection attempt can outlive its aborted request.
  process.stdout.write("", () => process.stderr.write("", () => process.exit()));
}
