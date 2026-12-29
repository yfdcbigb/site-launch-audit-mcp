#!/usr/bin/env node
// inboxfix-cli — free email authentication & deliverability checker (MIT)
// Zero dependencies. Node.js 18+.
import process from "node:process";
import { realpathSync } from "node:fs";
import { Resolver } from "node:dns/promises";
import { domainToUnicode, pathToFileURL } from "node:url";
import { publicFetch } from "../lib/safe-fetch.mjs";

export const VERSION = "1.1.0";
const SITE = "https://inboxfix.dafen5285.workers.dev";
const BUNDLE = "https://aeo-fixer.dafen5285.workers.dev/full-audit";
const USER_AGENT = "inboxfix-cli/" + VERSION + " (+https://github.com/yfdcbigb/inboxfix-cli)";

export const DEFAULT_TIMEOUT = 5000;
export const DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "s1", "s2", "protonmail", "protonmail2", "protonmail3"];
export const DNS_MODES = ["auto", "system", "doh"];
const DOH_ENDPOINTS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];
const SPF_LOOKUP_LIMIT = 10; // RFC 7208 section 4.6.4
const SPF_WALK_CAP = 50; // stop walking pathological include trees

const HELP = "inboxfix-cli v" + VERSION + " — free email authentication & deliverability checker\n\n" +
  "Usage:\n" +
  "  npx --yes github:yfdcbigb/inboxfix-cli <domain> [options]\n" +
  "  node bin/inboxfix.mjs <domain> [options]\n\n" +
  "The check runs locally: DNS lookups plus the domain's own MTA-STS policy file.\n\n" +
  "Options:\n" +
  "  --json                 Print the full report as JSON\n" +
  "  --fail-under <n>       Exit with code 1 if the score is below <n>, 0-100 (CI/CD gate)\n" +
  "  --timeout <ms>         Timeout per DNS query / HTTPS request (default " + DEFAULT_TIMEOUT + ")\n" +
  "  --dns <mode>           auto (default): system DNS, with DNS-over-HTTPS as a fallback;\n" +
  "                         system: system DNS only; doh: DNS-over-HTTPS only\n" +
  "  --no-color             Disable ANSI colors (also respects NO_COLOR)\n" +
  "  -h, --help             Show this help\n" +
  "  -v, --version          Show version\n\n" +
  "Examples:\n" +
  "  node bin/inboxfix.mjs example.com\n" +
  "  node bin/inboxfix.mjs you@example.com --json\n" +
  "  node bin/inboxfix.mjs example.com --fail-under 80\n\n" +
  "Exit codes: 0 ok, 1 score below --fail-under, 2 bad arguments or unresolvable domain\n\n" +
  "Source and issues: https://github.com/yfdcbigb/inboxfix-cli\n" +
  "Optional paid DNS fix pack ($19): " + SITE + "\n";

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

export function parseArgs(argv) {
  const opts = { json: false, failUnder: null, timeout: DEFAULT_TIMEOUT, dns: "auto", color: true, help: false, version: false, target: null };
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
    } else if (name === "--dns") {
      const v = eq === -1 ? argv[++i] : a.slice(eq + 1);
      if (!DNS_MODES.includes(v)) throw new Error("--dns requires one of: " + DNS_MODES.join(", "));
      opts.dns = v;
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

/** Accepts a bare domain, URL or email address. Returns a lowercase ASCII (punycode) domain. */
export function normalizeDomain(input) {
  const raw = String(input ?? "").trim();
  const invalid = () => new Error("Not a valid domain: " + (raw || "(empty)"));
  let host = raw.replace(/^mailto:/i, "");
  let isEmail = false;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    host = host.split(/[/?#]/)[0];
    if (host.includes("@")) {
      isEmail = true;
      host = host.slice(host.lastIndexOf("@") + 1);
    }
    host = "http://" + host;
  } else {
    // Non-special schemes are not punycoded by URL, so parse everything as http.
    host = host.replace(/^[a-z][a-z0-9+.-]*:/i, "http:");
  }
  try { host = new URL(host).hostname; } catch { throw invalid(); }
  host = host.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  // Mail is configured on the domain itself, not on its www host.
  if (!isEmail && labels[0] === "www" && labels.length > 2) labels.shift();
  const ok = labels.length >= 2 && labels.join(".").length <= 253 &&
    labels.every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l)) &&
    !/^(?:\d+|localhost|local|internal)$/.test(labels[labels.length - 1]);
  if (!ok) throw invalid();
  return labels.join(".");
}

// ---------------------------------------------------------------------------
// DNS access. Every lookup resolves to { records, nxdomain, error } and never rejects.
// ---------------------------------------------------------------------------

const ABSENT_CODES = new Set(["ENOTFOUND", "ENODATA"]);

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error("DNS query timed out"), { code: "ETIMEOUT" })), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Wraps any object with resolveMx / resolveTxt / resolveCname (node:dns/promises shape). */
export function createLookups(resolver, timeout = DEFAULT_TIMEOUT) {
  const cache = new Map();
  const query = (method, name, map) => {
    const key = method + " " + name;
    if (!cache.has(key)) {
      cache.set(key, withTimeout(Promise.resolve().then(() => resolver[method](name)), timeout).then(
        (records) => ({ records: records.map(map), nxdomain: false, error: null }),
        (e) => {
          const code = (e && e.code) || "EUNKNOWN";
          return ABSENT_CODES.has(code)
            ? { records: [], nxdomain: code === "ENOTFOUND", error: null }
            : { records: [], nxdomain: false, error: String(code) };
        },
      ));
    }
    return cache.get(key);
  };
  return {
    mx: (name) => query("resolveMx", name, (r) => r),
    txt: (name) => query("resolveTxt", name, (r) => (Array.isArray(r) ? r.join("") : String(r))),
    cname: (name) => query("resolveCname", name, (r) => r),
  };
}

const RR_TYPES = { MX: 15, TXT: 16, CNAME: 5 };
const RCODES = { 2: "ESERVFAIL", 3: "ENOTFOUND", 5: "EREFUSED" };
const codedError = (code) => Object.assign(new Error(code), { code });

/** Returns the character strings of one TXT record. Cloudflare quotes them, Google sends plain text. */
function parseTxtData(data) {
  if (!/^\s*"/.test(data)) return [data];
  const unescape = (s) => s.replace(/\\(\d{3}|[^])/g, (_, e) => (e.length === 3 ? String.fromCharCode(Number(e)) : e));
  return [...data.matchAll(/"((?:[^"\\]|\\[^])*)"/g)].map((m) => unescape(m[1]));
}

/** Converts a DoH JSON body to the node:dns/promises result shape, or throws an error with a node:dns code. */
export function parseDohAnswer(body, type) {
  if (!Number.isInteger(body?.Status)) throw codedError("EDOH");
  if (body.Status !== 0) throw codedError(RCODES[body.Status] ?? "RCODE " + body.Status);
  // Resolvers follow CNAMEs and list the whole chain, so keep only records of the requested type.
  const data = (Array.isArray(body.Answer) ? body.Answer : []).filter((r) => r?.type === RR_TYPES[type]).map((r) => String(r.data));
  const records = type === "TXT" ? data.map(parseTxtData)
    : type === "CNAME" ? data.map((d) => d.replace(/\.$/, ""))
    : data.map((d) => /^\s*(\d+)\s+(\S+)\s*$/.exec(d)).filter(Boolean).map((m) => ({ priority: Number(m[1]), exchange: m[2].replace(/\.$/, "") }));
  if (!records.length) throw codedError("ENODATA");
  return records;
}

/** DNS-over-HTTPS resolver with the same methods and error codes as node:dns/promises. */
export function createDohResolver(fetchImpl, timeout = DEFAULT_TIMEOUT) {
  let endpoints = DOH_ENDPOINTS;
  const budget = Math.max(1, Math.floor(timeout / endpoints.length)); // leave time for the second provider

  async function ask(endpoint, name, type) {
    let body;
    try {
      const res = await fetchImpl(endpoint + "?name=" + encodeURIComponent(name) + "&type=" + type, {
        headers: { accept: "application/dns-json", "user-agent": USER_AGENT },
        signal: AbortSignal.timeout(budget),
      });
      if (res.status !== 200) {
        await res.body?.cancel();
        throw new Error("HTTP " + res.status);
      }
      body = await res.json();
    } catch { throw codedError("EDOH"); }
    return parseDohAnswer(body, type);
  }

  async function query(name, type) {
    let failure;
    for (const endpoint of endpoints) {
      try { return await ask(endpoint, name, type); }
      catch (e) {
        if (ABSENT_CODES.has(e.code)) throw e; // a definitive answer
        if (e.code === "EDOH") endpoints = [...DOH_ENDPOINTS.filter((x) => x !== endpoint), endpoint]; // try the other one first from now on
        if (!failure || failure.code === "EDOH") failure = e; // a DNS error says more than a connection error
      }
    }
    throw failure;
  }
  return {
    resolveMx: (name) => query(name, "MX"),
    resolveTxt: (name) => query(name, "TXT"),
    resolveCname: (name) => query(name, "CNAME"),
  };
}

const DOH_UNREACHABLE = new Set(["EDOH", "ETIMEOUT"]);

/**
 * System DNS with DNS-over-HTTPS as a safety net. Some networks answer A queries but return
 * "no data" (or NXDOMAIN) for MX and TXT, which looks exactly like a domain without records.
 * The MX and TXT answers for the target domain decide whether system DNS can be trusted:
 *   - both empty or failed: DoH takes over for every query, if it is reachable
 *   - one empty, but DoH has records for it: the resolver filters that type, DoH takes over
 *   - otherwise: system DNS stays in charge, and DoH only retries individual failed queries
 * system and doh are createLookups() results.
 */
export function createFallbackLookups(domain, system, doh) {
  let path = "system";
  let note = null;
  let verdict;

  const probe = async () => {
    const types = ["mx", "txt"];
    const sys = await Promise.all(types.map((t) => system[t](domain)));
    const suspect = types.filter((_, i) => !sys[i].records.length);
    if (!suspect.length) return false;
    const alt = await Promise.all(suspect.map((t) => doh[t](domain)));
    const takeOver = suspect.length === types.length
      ? alt.some((r) => !DOH_UNREACHABLE.has(r.error))
      : alt[0].records.length > 0 && !sys[types.indexOf(suspect[0])].error;
    if (takeOver) {
      path = "doh";
      note = suspect.length < types.length ? "system resolver returned incomplete records; used DNS-over-HTTPS"
        : sys.every((r) => r.error) ? "system resolver failed (" + describeError(sys[0].error) + "); used DNS-over-HTTPS"
        : "system resolver returned no records; used DNS-over-HTTPS";
    }
    return takeOver;
  };

  const query = (type) => async (name) => {
    const pending = system[type](name); // started early: the verdict usually confirms system DNS
    if (await (verdict ??= probe())) {
      const res = await doh[type](name);
      if (!res.error) return res;
      const sys = await pending;
      return sys.records.length ? sys : res;
    }
    const sys = await pending;
    if (!sys.error) return sys;
    const res = await doh[type](name);
    if (res.error) return sys;
    path = "doh";
    note ??= "some system lookups failed; retried them with DNS-over-HTTPS";
    return res;
  };
  return { mx: query("mx"), txt: query("txt"), cname: query("cname"), status: () => ({ resolver: path, note }) };
}

/** Lookups for one --dns mode. system and doh have the node:dns/promises shape. */
export function lookupsFor(mode, domain, { system, doh, timeout = DEFAULT_TIMEOUT }) {
  if (mode === "auto") return createFallbackLookups(domain, createLookups(system, timeout), createLookups(doh, timeout));
  return { ...createLookups(mode === "doh" ? doh : system, timeout), status: () => ({ resolver: mode, note: null }) };
}

const describeError = (code) => ({
  EDOH: "DNS-over-HTTPS unreachable",
  ESERVFAIL: "SERVFAIL",
  ETIMEOUT: "timed out",
  EREFUSED: "REFUSED",
  ECONNREFUSED: "DNS server unreachable",
}[code] || code);

// ---------------------------------------------------------------------------
// MX
// ---------------------------------------------------------------------------

const MX_PROVIDERS = [
  ["Google Workspace", ["google.com", "googlemail.com"]],
  ["Microsoft 365", ["mail.protection.outlook.com", "mx.microsoft"]],
  ["Cloudflare Email Routing", ["mx.cloudflare.net"]],
  ["Proton Mail", ["protonmail.ch"]],
  ["Zoho Mail", ["zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zoho.jp", "zohocloud.ca"]],
  ["Fastmail", ["messagingengine.com"]],
  ["iCloud Mail", ["mail.icloud.com"]],
  ["Mimecast", ["mimecast.com", "mimecast.co.za"]],
  ["Proofpoint", ["pphosted.com", "ppe-hosted.com"]],
];

const cleanHost = (h) => String(h ?? "").toLowerCase().replace(/\.$/, "");

export function isNullMx(records) {
  return records.length === 1 && cleanHost(records[0].exchange) === "";
}

/** Provider name of the most preferred recognised MX host, or null. */
export function detectProvider(records) {
  for (const { exchange } of [...records].sort((a, b) => a.priority - b.priority)) {
    const host = cleanHost(exchange);
    for (const [name, suffixes] of MX_PROVIDERS) {
      if (suffixes.some((s) => host === s || host.endsWith("." + s))) return name;
    }
    if (/^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/.test(host)) return "Amazon SES / WorkMail";
  }
  return null;
}

// ---------------------------------------------------------------------------
// SPF
// ---------------------------------------------------------------------------

const SPF_MECHANISMS = new Set(["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"]);
const SPF_LOOKUP_MECHANISMS = new Set(["include", "a", "mx", "ptr", "exists"]);

export const isSpf = (txt) => /^v=spf1(?:\s|$)/i.test(txt);

/** Parses one SPF record. Mechanisms after "all" are dropped, as receivers ignore them. */
export function parseSpf(record) {
  const out = { mechanisms: [], all: null, redirect: null, invalid: [] };
  for (const token of record.trim().split(/\s+/).slice(1)) {
    const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(token);
    if (modifier) {
      if (modifier[1].toLowerCase() === "redirect") out.redirect = cleanHost(modifier[2]);
      continue;
    }
    const m = /^([+\-~?]?)([a-z0-9]+)(?:([:/])(.*))?$/i.exec(token);
    const name = m && m[2].toLowerCase();
    if (!m || !SPF_MECHANISMS.has(name)) { out.invalid.push(token); continue; }
    if (out.all) continue;
    const qualifier = m[1] || "+";
    if (name === "all") out.all = qualifier;
    else out.mechanisms.push({ qualifier, name, value: m[3] === ":" ? m[4] : "" });
  }
  if (out.all) out.redirect = null; // redirect= is ignored when "all" is present
  return out;
}

/**
 * Walks include: and redirect= and counts DNS-querying terms.
 * getTxt(name) must resolve to { records: string[], error }.
 */
export async function analyzeSpf(record, domain, getTxt) {
  const result = { lookups: 0, capped: false, all: null, issues: [], errors: [] };

  async function follow(kind, rawTarget, path) {
    const target = cleanHost(rawTarget);
    if (!target) { result.issues.push(kind + " has no domain"); return null; }
    if (target.includes("%")) return null; // macros depend on the sender, cannot be expanded
    if (path.includes(target)) { result.issues.push(kind + target + " creates a loop"); return null; }
    const res = await getTxt(target);
    if (res.error) { result.errors.push(target + " (" + describeError(res.error) + ")"); return null; }
    const spf = res.records.filter(isSpf);
    if (spf.length !== 1) {
      result.issues.push(kind + target + (spf.length ? " has multiple SPF records" : " has no SPF record"));
      return null;
    }
    return walk(spf[0], [...path, target]);
  }

  async function walk(text, path) {
    const spf = parseSpf(text);
    for (const t of spf.invalid) result.issues.push('invalid term "' + t + '"');
    for (const m of spf.mechanisms) { // warm the cache so siblings resolve in parallel
      if (m.name === "include" && m.value && !m.value.includes("%")) getTxt(cleanHost(m.value));
    }
    for (const m of spf.mechanisms) {
      if (!SPF_LOOKUP_MECHANISMS.has(m.name)) continue;
      if (result.lookups >= SPF_WALK_CAP) { result.capped = true; return spf.all; }
      result.lookups++;
      if (m.name === "include") await follow("include:", m.value, path);
    }
    if (spf.redirect !== null) {
      if (result.lookups >= SPF_WALK_CAP) { result.capped = true; return null; }
      result.lookups++;
      return follow("redirect=", spf.redirect, path);
    }
    return spf.all;
  }

  result.all = await walk(record, [domain]);
  result.issues = [...new Set(result.issues)];
  result.errors = [...new Set(result.errors)];
  return result;
}

// ---------------------------------------------------------------------------
// DMARC, DKIM, MTA-STS, BIMI
// ---------------------------------------------------------------------------

/** Parses "k=v; k2=v2" records (DMARC, DKIM, MTA-STS, BIMI). */
export function parseTags(record) {
  const tags = {};
  for (const part of record.split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    const key = part.slice(0, i).trim().toLowerCase();
    if (key && !(key in tags)) tags[key] = part.slice(i + 1).trim();
  }
  return tags;
}

export const isDmarc = (txt) => /^v\s*=\s*DMARC1\s*(?:;|$)/i.test(txt.trim());

/** inherited: record came from a parent domain, so sp= takes precedence over p=. */
export function parseDmarc(record, inherited = false) {
  const tags = parseTags(record);
  const rua = (tags.rua || "").split(",").map((s) => s.trim()).filter(Boolean);
  let policy = ((inherited && tags.sp) || tags.p || "").toLowerCase();
  const valid = ["none", "quarantine", "reject"].includes(policy);
  if (!valid && rua.length) policy = "none"; // RFC 7489 section 6.6.3
  else if (!valid) policy = null;
  const pct = /^\d{1,3}$/.test(tags.pct ?? "") ? Math.min(100, Number(tags.pct)) : 100;
  return { policy, valid, pct, testing: (tags.t || "").toLowerCase() === "y", rua };
}

/** Looks at _dmarc.<domain>, then at parent domains, as receivers do. */
export async function findDmarc(domain, getTxt) {
  const labels = domain.split(".");
  let first = null;
  for (let i = 0; labels.length - i >= 2; i++) {
    const name = labels.slice(i).join(".");
    const res = await getTxt("_dmarc." + name);
    const records = res.records.filter(isDmarc);
    const found = { records, error: res.error, source: name, inherited: i > 0 };
    if (records.length || res.error) return found;
    first ??= found;
  }
  return first;
}

/** Classifies one selector from its TXT and CNAME answers. */
export function classifyDkim(selector, txt, cname) {
  for (const record of txt.records) {
    const tags = parseTags(record);
    if (tags.p === undefined || (tags.v && tags.v.toUpperCase() !== "DKIM1")) continue;
    return { selector, state: tags.p ? "active" : "revoked" };
  }
  // Require a DKIM-looking target so a wildcard CNAME is not mistaken for a selector.
  const target = cname.records.find((t) => /domainkey|dkim/i.test(t));
  if (target) return { selector, state: "cname" };
  return { selector, state: txt.error ? "error" : "absent", ...(txt.error && { error: txt.error }) };
}

export function parseMtaStsMode(policy) {
  const fields = {};
  for (const line of policy.split(/\r?\n/)) {
    const m = /^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i.exec(line);
    if (m && !(m[1] in fields)) fields[m[1]] = m[2];
  }
  return fields.version === "STSv1" && ["enforce", "testing", "none"].includes(fields.mode) ? fields.mode : null;
}

async function fetchMtaSts(domain, fetchImpl, timeout) {
  try {
    const res = await fetchImpl("https://mta-sts." + domain + "/.well-known/mta-sts.txt", {
      redirect: "manual", // RFC 8461: redirects must not be followed
      headers: { "user-agent": USER_AGENT },
      signal: AbortSignal.timeout(timeout),
    });
    if (res.status !== 200) {
      await res.body?.cancel();
      return { mode: null, error: "HTTP " + res.status };
    }
    const mode = parseMtaStsMode(await res.text());
    return { mode, error: mode ? null : "invalid policy file" };
  } catch (e) {
    return { mode: null, error: e?.name === "TimeoutError" ? "timed out" : e?.code === "EBLOCKED" ? "refused, not a public address" : (e?.cause?.code || "request failed") };
  }
}

// ---------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------

export async function collect(domain, { lookups, fetchImpl, timeout = DEFAULT_TIMEOUT }) {
  const [mx, txt, dmarc, dkim, mtaSts, bimi] = await Promise.all([
    lookups.mx(domain),
    lookups.txt(domain),
    findDmarc(domain, lookups.txt),
    Promise.all(DKIM_SELECTORS.map(async (s) => {
      const name = s + "._domainkey." + domain;
      return classifyDkim(s, ...(await Promise.all([lookups.txt(name), lookups.cname(name)])));
    })),
    lookups.txt("_mta-sts." + domain).then(async (res) => {
      const present = res.records.some((r) => /^v=STSv1\s*(?:;|$)/.test(r));
      return { present, dnsError: res.error, ...(present ? await fetchMtaSts(domain, fetchImpl, timeout) : { mode: null, error: null }) };
    }),
    lookups.txt("default._bimi." + domain),
  ]);
  const spfRecords = txt.records.filter(isSpf);
  const spf = {
    records: spfRecords,
    error: txt.error,
    analysis: spfRecords.length === 1 ? await analyzeSpf(spfRecords[0], domain, lookups.txt) : null,
  };
  return { domain, mx, txt, spf, dmarc, dkim, mtaSts, bimi };
}

/** Returns an error message when the domain cannot be evaluated at all, else null. */
export function unresolvableReason({ domain, mx, txt, dmarc }) {
  if (mx.records.length || txt.records.length) return null;
  if (mx.nxdomain || txt.nxdomain) return "Domain does not exist: " + domain;
  if (mx.error && txt.error && dmarc.error) return "Could not resolve " + domain + " (" + describeError(mx.error) + ")";
  return null;
}

// ---------------------------------------------------------------------------
// Evaluation (pure)
// ---------------------------------------------------------------------------

const check = (id, label, status, points, maxPoints, detail, fix = null) => ({ id, label, status, points, maxPoints, detail, fix });
const lookupError = (id, label, maxPoints, code) =>
  check(id, label, "warn", 0, maxPoints, "DNS lookup error: " + describeError(code), "Re-run the check; if it persists, ask your DNS host about failing answers for this name.");

function evalMx({ mx }) {
  const label = "MX records";
  if (mx.error) return lookupError("mx", label, 20, mx.error);
  if (!mx.records.length) {
    return check("mx", label, "fail", 0, 20, "No MX records found", "Add your mail provider's MX records, or a null MX (0 .) if this domain never receives mail.");
  }
  if (isNullMx(mx.records)) {
    return check("mx", label, "info", 20, 20, "Null MX: this domain explicitly accepts no mail", "To receive mail here, replace the null MX with your provider's MX records.");
  }
  const hosts = [...mx.records].sort((a, b) => a.priority - b.priority).map((r) => cleanHost(r.exchange) || ".");
  const provider = detectProvider(mx.records);
  const shown = hosts.slice(0, 2).join(", ") + (hosts.length > 2 ? " +" + (hosts.length - 2) + " more" : "");
  return check("mx", label, "pass", 20, 20, (provider ? provider + ": " : "") + shown);
}

function evalSpf({ spf, dmarc }) {
  const L = { record: "SPF record", policy: "SPF policy", lookups: "SPF DNS lookups" };
  const skip = (why, fix) => [
    check("spf-policy", L.policy, "info", 0, 10, "Not evaluated: " + why, fix),
    check("spf-lookups", L.lookups, "info", 0, 0, "Not evaluated: " + why, fix),
  ];
  if (spf.error) return [lookupError("spf-record", L.record, 20, spf.error), ...skip("SPF lookup failed", "Re-run the check.")];
  if (!spf.records.length) {
    return [
      check("spf-record", L.record, "fail", 0, 20, "No SPF record found", 'Publish one TXT record: "v=spf1 include:<your provider> -all" (or "v=spf1 -all" if you never send).'),
      ...skip("no SPF record", "Publish an SPF record first."),
    ];
  }
  if (spf.records.length > 1) {
    return [
      check("spf-record", L.record, "fail", 15, 20, spf.records.length + " SPF records found (RFC 7208 permerror)", "Merge them into a single TXT record starting with v=spf1 and delete the others."),
      ...skip("multiple SPF records", "Merge your SPF records first."),
    ];
  }

  const a = spf.analysis;
  const record = check("spf-record", L.record, "pass", 20, 20, spf.records[0]);

  const enforced = ["quarantine", "reject"].includes(effectiveDmarcPolicy(dmarc));
  let policy;
  if (a.all === "-") policy = check("spf-policy", L.policy, "pass", 10, 10, "-all (hard fail): unlisted senders are rejected");
  else if (a.all === "~") {
    policy = enforced
      ? check("spf-policy", L.policy, "pass", 7, 10, "~all (soft fail), backed by an enforced DMARC policy")
      : check("spf-policy", L.policy, "warn", 7, 10, "~all (soft fail): unlisted senders are only marked", "Once every legitimate sender is listed, change ~all to -all.");
  } else if (a.all === "+") policy = check("spf-policy", L.policy, "fail", 2, 10, "+all lets anyone send as this domain", "Replace +all with -all (or ~all while testing).");
  else if (a.all === "?") policy = check("spf-policy", L.policy, "warn", 2, 10, "?all (neutral) gives no protection", "Replace ?all with -all (or ~all while testing).");
  else policy = check("spf-policy", L.policy, "warn", 2, 10, a.errors.length ? "Could not determine the all qualifier: " + a.errors.join(", ") : "No all mechanism: unlisted senders are treated as neutral", "End the SPF record with -all (or ~all while testing).");

  const count = a.lookups + (a.capped ? "+" : "") + " of " + SPF_LOOKUP_LIMIT + " allowed DNS lookups";
  let lookups;
  if (a.lookups > SPF_LOOKUP_LIMIT || a.issues.length) {
    const why = a.issues.length ? "; " + a.issues.slice(0, 3).join("; ") + (a.issues.length > 3 ? "; +" + (a.issues.length - 3) + " more" : "") : "";
    const fix = a.lookups > SPF_LOOKUP_LIMIT
      ? "Remove unused include: entries or replace them with ip4:/ip6: ranges to get to 10 or fewer."
      : "Correct or remove the broken SPF term; receivers treat it as a permanent error.";
    lookups = check("spf-lookups", L.lookups, "warn", -5, 0, count + why, fix);
  } else if (a.errors.length) {
    lookups = check("spf-lookups", L.lookups, "warn", 0, 0, "At least " + count + "; DNS lookup error: " + a.errors.join(", "), "Re-run the check; if it persists, that sender's SPF record is failing to resolve.");
  } else lookups = check("spf-lookups", L.lookups, "pass", 0, 0, count);
  return [record, policy, lookups];
}

/** pct below 100 and t=y make receivers apply the next weaker policy to some or all mail. */
function effectiveDmarcPolicy(dmarc) {
  if (dmarc.records.length !== 1) return null;
  const { policy, pct, testing } = parseDmarc(dmarc.records[0], dmarc.inherited);
  if (pct === 100 && !testing) return policy;
  return { reject: "quarantine", quarantine: "none" }[policy] ?? policy;
}

function evalDmarc({ domain, dmarc }) {
  const L = { record: "DMARC record", policy: "DMARC policy", rua: "DMARC reporting" };
  const skip = (why, fix) => [
    check("dmarc-policy", L.policy, "info", 0, 15, "Not evaluated: " + why, fix),
    check("dmarc-rua", L.rua, "info", 0, 0, "Not evaluated: " + why, fix),
  ];
  if (dmarc.error) return [lookupError("dmarc-record", L.record, 15, dmarc.error), ...skip("DMARC lookup failed", "Re-run the check.")];
  if (!dmarc.records.length) {
    return [
      check("dmarc-record", L.record, "fail", 0, 15, "No DMARC record at _dmarc." + domain, 'Publish TXT at _dmarc.' + domain + ': "v=DMARC1; p=none; rua=mailto:<you>", then tighten the policy.'),
      ...skip("no DMARC record", "Publish a DMARC record first."),
    ];
  }
  if (dmarc.records.length > 1) {
    return [
      check("dmarc-record", L.record, "fail", 0, 15, dmarc.records.length + " DMARC records found: receivers ignore all of them", "Keep exactly one TXT record at _dmarc." + dmarc.source + "."),
      ...skip("multiple DMARC records", "Remove the duplicate DMARC records first."),
    ];
  }

  const d = parseDmarc(dmarc.records[0], dmarc.inherited);
  const record = check("dmarc-record", L.record, "pass", 15, 15, dmarc.records[0] + (dmarc.inherited ? " (inherited from " + dmarc.source + ")" : ""));
  const points = { reject: 15, quarantine: 10, none: 3 }[effectiveDmarcPolicy(dmarc)] ?? 0;
  let policy;
  if (d.policy === null) policy = check("dmarc-policy", L.policy, "fail", 0, 15, "Missing or invalid p= tag", "Set p=quarantine or p=reject (p=none while monitoring).");
  else if (!d.valid) policy = check("dmarc-policy", L.policy, "warn", points, 15, "Missing or invalid p= tag, treated as p=none", "Set p=quarantine or p=reject.");
  else if (d.policy === "none") policy = check("dmarc-policy", L.policy, "warn", points, 15, "p=none: monitoring only, spoofed mail is still delivered", "Review the reports, then move to p=quarantine and finally p=reject.");
  else if (d.testing || d.pct < 100) {
    policy = check("dmarc-policy", L.policy, "warn", points, 15, "p=" + d.policy + (d.testing ? " in test mode (t=y)" : " applied to only " + d.pct + "% of mail"),
      d.testing ? "Remove t=y to enforce the policy." : "Raise pct to 100 (or remove it) to enforce the policy on all mail.");
  } else if (d.policy === "quarantine") policy = check("dmarc-policy", L.policy, "pass", points, 15, "p=quarantine: spoofed mail goes to spam (p=reject is stricter)");
  else policy = check("dmarc-policy", L.policy, "pass", points, 15, "p=reject: spoofed mail is refused");

  const rua = d.rua.length
    ? check("dmarc-rua", L.rua, "pass", 0, 0, "Aggregate reports sent to " + d.rua.length + " address" + (d.rua.length > 1 ? "es" : ""))
    : check("dmarc-rua", L.rua, "warn", -3, 0, "No rua= address: you get no reports about spoofing or failures", "Add rua=mailto:dmarc@" + dmarc.source + " to the DMARC record.");
  return [record, policy, rua];
}

/** Null MX plus an SPF record that authorises nobody: the domain neither receives nor sends. */
function isNoMailDomain({ mx, spf }) {
  if (!isNullMx(mx.records) || spf.records.length !== 1) return false;
  const p = parseSpf(spf.records[0]);
  return p.all === "-" && !p.mechanisms.length && !p.invalid.length;
}

function evalDkim(data) {
  const { dkim } = data;
  const by = (state) => dkim.filter((s) => s.state === state).map((s) => s.selector);
  const active = by("active"), revoked = by("revoked"), cname = by("cname"), errors = dkim.filter((s) => s.state === "error");
  const C = (...rest) => check("dkim", "DKIM keys", ...rest);
  if (active.length) return C("pass", 15, 15, "Found selector" + (active.length > 1 ? "s" : "") + ": " + active.join(", "));
  if (isNoMailDomain(data)) {
    return C("info", 15, 15, "Not needed: this domain sends no mail" + (revoked.length ? " (keys explicitly revoked)" : ""), "If you start sending mail from this domain, publish a DKIM key first.");
  }
  if (cname.length) return C("warn", 5, 15, "CNAME without a published key: " + cname.join(", "), "Enable DKIM signing in your mail provider's admin console so the key goes live.");
  if (revoked.length) return C("warn", 0, 15, "Only revoked (empty) keys found: " + revoked.join(", "), "Generate a new DKIM key at your mail provider and publish it.");
  if (errors.length) return C("warn", 0, 15, "None found; DNS lookup error on " + errors.length + " of " + dkim.length + " selectors: " + describeError(errors[0].error), "Re-run the check.");
  return C("warn", 0, 15, "None of " + dkim.length + " common selectors found (yours may be custom)", "Enable DKIM at your mail provider; if it already signs with a custom selector, ignore this.");
}

function evalMtaSts({ domain, mtaSts: m }) {
  const C = (...rest) => check("mta-sts", "MTA-STS (bonus)", ...rest);
  if (m.dnsError) return { ...lookupError("mta-sts", "MTA-STS (bonus)", 3, m.dnsError) };
  if (!m.present) return C("info", 0, 3, "Not configured (optional)", "Publish _mta-sts." + domain + " and a policy file to require TLS for incoming mail.");
  if (m.mode === "enforce") return C("pass", 3, 3, "mode: enforce");
  if (m.mode === "testing") return C("warn", 2, 3, "mode: testing", "Switch the policy file to mode: enforce once TLS reports are clean.");
  if (m.mode === "none") return C("warn", 1, 3, "mode: none (disabled)", "Set mode: testing, then enforce, in the policy file.");
  return C("warn", 1, 3, "TXT record found, but the policy could not be read: " + m.error, "Serve a valid policy at https://mta-sts." + domain + "/.well-known/mta-sts.txt");
}

function evalBimi({ domain, bimi, dmarc }) {
  const C = (...rest) => check("bimi", "BIMI (bonus)", ...rest);
  if (bimi.error) return lookupError("bimi", "BIMI (bonus)", 2, bimi.error);
  const record = bimi.records.find((r) => /^v=BIMI1\s*(?:;|$)/i.test(r));
  const setup = "Once DMARC is enforced, publish default._bimi." + domain + " to show your logo in inboxes.";
  if (!record) return C("info", 0, 2, "Not configured (optional)", setup);
  if (!parseTags(record).l) return C("info", 0, 2, "Record found, but it has no logo URL (l=)", "Add l=https://.../logo.svg to the BIMI record.");
  if (!["quarantine", "reject"].includes(effectiveDmarcPolicy(dmarc))) {
    return C("warn", 1, 2, "Logo published, but DMARC is not enforced so inboxes ignore it", "Move DMARC to p=quarantine or p=reject at pct=100.");
  }
  return C("pass", 2, 2, "Logo record published");
}

export function gradeFor(score) {
  return score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
}

export function scoreChecks(checks) {
  return Math.max(0, Math.min(100, checks.reduce((sum, ch) => sum + ch.points, 0)));
}

/** Turns collected lookup results into the final report. */
export function evaluate(data, resolver = "system") {
  const checks = [evalMx(data), ...evalSpf(data), ...evalDmarc(data), evalDkim(data), evalMtaSts(data), evalBimi(data)];
  const score = scoreChecks(checks);
  const count = (status) => checks.filter((ch) => ch.status === status).length;
  const nullMx = isNullMx(data.mx.records);
  return {
    ok: true,
    tool: "inboxfix-cli",
    version: VERSION,
    domain: data.domain,
    resolver,
    score,
    grade: gradeFor(score),
    summary: { passed: count("pass"), warnings: count("warn"), failed: count("fail"), info: count("info") },
    mx: {
      provider: detectProvider(data.mx.records),
      nullMx,
      records: nullMx ? [] : data.mx.records.map((r) => ({ priority: r.priority, exchange: cleanHost(r.exchange) })),
    },
    dkimSelectors: data.dkim.filter((s) => s.state === "active").map((s) => s.selector),
    checks,
  };
}

// The policy host is chosen by the domain being checked, so it gets the guarded fetch and a small size limit.
const policyFetch = (url, init) => publicFetch(url, { ...init, maxBytes: 64 * 1024 });

/** Looks up and grades one normalized domain. Resolves to { report, resolver, note } or { error, resolver }. */
export async function audit(domain, { resolver, dohResolver, fetchImpl, dns = "auto", timeout = DEFAULT_TIMEOUT } = {}) {
  // Two tries inside the overall per-query budget, so one lost UDP packet is not an error.
  const system = resolver ?? new Resolver({ timeout: Math.max(1, Math.ceil(timeout / 3)), tries: 2 });
  try {
    const doh = dohResolver ?? createDohResolver(fetchImpl ?? fetch, timeout);
    const lookups = lookupsFor(dns, domain, { system, doh, timeout });
    const data = await collect(domain, { lookups, fetchImpl: fetchImpl ?? policyFetch, timeout });
    const { resolver: used, note } = lookups.status();
    const error = unresolvableReason(data);
    return error ? { error, resolver: used } : { report: evaluate(data, used), resolver: used, note };
  } finally {
    system.cancel?.();
  }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

// DNS answers are untrusted: strip control characters so they cannot drive the terminal.
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, "");

const shorten = (s) => (s.length > 160 ? s.slice(0, 159) + "…" : s); // --json keeps the full text

export function formatReport(r, useColor = false, dnsNote = null) {
  const c = (code) => (s) => (useColor ? "\x1b[" + code + "m" + s + "\x1b[0m" : s);
  const bold = c("1"), dim = c("2"), green = c("32"), yellow = c("33"), red = c("31"), cyan = c("36"), blue = c("34");
  const col = r.score >= 80 ? green : r.score >= 60 ? yellow : red;
  const icon = { pass: green("✔"), warn: yellow("▲"), fail: red("✖"), info: blue("ℹ") };
  const filled = Math.round(r.score / 5);
  const provider = r.mx.nullMx ? "none, null MX" : r.mx.provider || (r.mx.records.length ? "other / self-hosted" : "none");
  const unicode = domainToUnicode(r.domain);
  const width = Math.max(...r.checks.map((ch) => ch.label.length));
  const lines = [
    bold("InboxFix") + dim(" · Email Authentication & Deliverability · v" + VERSION),
    dim("─".repeat(64)),
    "Domain: " + cyan(r.domain) + dim((unicode && unicode !== r.domain ? "  " + unicode : "") + "  (mail provider: " + provider + ")"),
    "Score:  " + col(bold(r.score + "/100")) + "  " + col("█".repeat(filled) + "░".repeat(20 - filled)) + "  Grade " + col(bold(r.grade)),
    "Checks: " + green(r.summary.passed + " passed") + " · " + yellow(r.summary.warnings + (r.summary.warnings === 1 ? " warning" : " warnings")) + " · " + red(r.summary.failed + " failed") + dim(" · " + r.summary.info + " info"),
    ...(dnsNote ? [dim("DNS: " + dnsNote)] : []),
    "",
    bold("Checks") + dim(" (points earned / available)"),
  ];
  for (const ch of r.checks) {
    const pts = ch.maxPoints ? ch.points + "/" + ch.maxPoints : ch.points ? String(ch.points) : "-";
    lines.push("  " + icon[ch.status] + " " + ch.label.padEnd(width) + "  " + dim(pts.padStart(5)) + "  " + shorten(clean(ch.detail)));
    if (ch.fix) lines.push("      " + cyan(ch.status === "info" ? "Tip: " : "Fix: ") + clean(ch.fix));
  }
  lines.push(
    "",
    bold("Next step"),
    "  Optional $19 DNS fix pack (SPF, DKIM, DMARC records tailored to your provider): " + cyan(SITE),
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
  const fail = (message, domain, resolver) => {
    if (opts.json) out(JSON.stringify({ ok: false, tool: "inboxfix-cli", version: VERSION, domain, resolver, error: message }, null, 2));
    else err("Error: " + clean(message));
    return 2;
  };

  let domain;
  try { domain = normalizeDomain(opts.target); }
  catch (e) { return fail(e.message, null); }

  try {
    const { report, resolver, note, error } = await audit(domain, {
      resolver: deps.resolver, dohResolver: deps.dohResolver, fetchImpl: deps.fetchImpl, dns: opts.dns, timeout: opts.timeout,
    });
    if (error) return fail(error, domain, resolver);
    out(opts.json ? JSON.stringify(report, null, 2) : formatReport(report, useColor, note));
    if (opts.failUnder !== null && report.score < opts.failUnder) {
      const message = "Gate failed: score " + report.score + " is below --fail-under " + opts.failUnder;
      if (opts.json) err(message);
      else out("\n" + (useColor ? "\x1b[31m" + message + "\x1b[0m" : message));
      return 1;
    }
    return 0;
  } catch (e) {
    return fail("Unexpected failure: " + (e?.message ?? e), domain);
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
