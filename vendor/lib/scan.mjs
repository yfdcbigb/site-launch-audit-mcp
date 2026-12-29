// The 14-check AI Search Readiness engine. Runs entirely on this machine. MIT.
// It requests only the target site: the page, /robots.txt, /llms.txt and its XML sitemap.
// aeo_fixer.py is a port of this file; test/parity.test.mjs keeps the two in step.
import { assertPublicUrl, publicFetch } from "./safe-fetch.mjs";

export const VERSION = "2.0.0";
const USER_AGENT = "Mozilla/5.0 (compatible; aeo-fixer-cli/" + VERSION + "; +https://github.com/yfdcbigb/aeo-fixer-cli)";
const FETCH_TIMEOUT_MS = 10000; // per resource, including redirects and body
const MAX_REDIRECTS = 10;
const MAX_TAG = 8192; // longest <link> or <html> tag that is inspected

export const AI_BOTS = [
  { name: "OAI-SearchBot", vendor: "OpenAI", role: "ChatGPT Search index", group: "search" },
  { name: "ChatGPT-User", vendor: "OpenAI", role: "Live ChatGPT browsing", group: "search" },
  { name: "ClaudeBot", vendor: "Anthropic", role: "Claude web index", group: "search" },
  { name: "Claude-SearchBot", vendor: "Anthropic", role: "Claude Search index", group: "search" },
  { name: "Claude-User", vendor: "Anthropic", role: "Live Claude browsing", group: "search" },
  { name: "PerplexityBot", vendor: "Perplexity", role: "Perplexity AI search", group: "search" },
  { name: "Perplexity-User", vendor: "Perplexity", role: "Live Perplexity browsing", group: "search" },
  { name: "GPTBot", vendor: "OpenAI", role: "OpenAI model training", group: "training" },
  { name: "Google-Extended", vendor: "Google", role: "Gemini training control (not Search)", group: "training" },
  { name: "Applebot-Extended", vendor: "Apple", role: "Apple Intelligence training control", group: "training" },
];
const SEARCH_BOT_COUNT = AI_BOTS.filter((b) => b.group === "search").length;

// ---------------------------------------------------------------------------
// Input and network
// ---------------------------------------------------------------------------

/** Bare domains become https://. Returns a URL, or throws with a readable message. */
export function normalizeUrl(raw) {
  let text = String(raw ?? "").trim();
  if (!text) throw new Error("Please enter a public http(s) URL, e.g. https://example.com");
  if (text.length > 2048) throw new Error("URL is too long (maximum 2048 characters)");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = "https://" + text;
  let url;
  try { url = new URL(text); } catch { throw new Error("Not a valid URL: " + raw); }
  assertPublicUrl(url);
  if (!url.hostname.includes(".")) throw new Error("Not a public host name: " + url.hostname);
  if (url.port && url.port !== "80" && url.port !== "443") throw new Error("Only ports 80 and 443 are supported");
  return url;
}

/** Follows redirects by hand, because every hop must be a public address too. Never rejects. */
async function get(startUrl, accept, fetchImpl, timeout) {
  const started = Date.now();
  const signal = AbortSignal.timeout(timeout);
  let url = startUrl;
  try {
    for (let hop = 0; ; hop++) {
      const target = assertPublicUrl(url);
      target.hash = "";
      url = target.href;
      const res = await fetchImpl(url, {
        redirect: "manual",
        signal,
        headers: { "user-agent": USER_AGENT, accept, "accept-language": "en-US,en;q=0.9" },
      });
      const ms = Date.now() - started;
      const location = res.headers.get("location");
      if ([301, 302, 303, 307, 308].includes(res.status) && location) {
        await res.body?.cancel();
        if (hop >= MAX_REDIRECTS) throw new Error("too many redirects");
        url = new URL(Buffer.from(location, "latin1").toString("utf8"), url).href;
        continue;
      }
      const body = await res.text();
      return { ok: res.status >= 200 && res.status < 300, status: res.status, finalUrl: url, headers: res.headers, body, ms, truncated: Boolean(res.truncated), error: null };
    }
  } catch (error) {
    return { ok: false, status: 0, finalUrl: url, headers: new Headers(), body: "", ms: Date.now() - started, truncated: false, error };
  }
}

function describeError(e) {
  if (e?.name === "TimeoutError") return "request timed out";
  return e?.cause?.code || e?.cause?.errors?.[0]?.code || e?.cause?.message || e?.message || "request failed";
}

// ---------------------------------------------------------------------------
// HTML helpers. Pages are untrusted, so each helper walks the document once
// instead of using patterns that can take quadratic time on hostile input.
// ---------------------------------------------------------------------------

const findFrom = (re, text, index) => { re.lastIndex = index; return re.exec(text); };

export function decodeHtmlEntities(text) {
  return text
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#x27;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/\s+/g, " ")
    .trim();
}

function stripTags(html) {
  const end = html.lastIndexOf(">") + 1;
  return html.slice(0, end).replace(/<[^>]+>/g, " ") + html.slice(end);
}

function stripElements(html, tag) {
  const open = new RegExp("<" + tag, "gi"), close = new RegExp("</" + tag + ">", "gi");
  let out = "", pos = 0;
  for (let m; (m = findFrom(open, html, pos));) {
    const end = findFrom(close, html, open.lastIndex);
    if (!end) break;
    out += html.slice(pos, m.index) + " ";
    pos = close.lastIndex;
  }
  return out + html.slice(pos);
}

/** Inner HTML of the first element, or null. */
function firstElement(html, tag) {
  const open = findFrom(new RegExp("<" + tag, "gi"), html, 0);
  const gt = open ? html.indexOf(">", open.index) : -1;
  const close = gt === -1 ? null : findFrom(new RegExp("</" + tag + ">", "gi"), html, gt + 1);
  return close ? html.slice(gt + 1, close.index) : null;
}

/** Tests an anchored pattern against each <tag ...> and returns the first match. */
function matchTag(html, tag, pattern) {
  const open = new RegExp("<" + tag, "gi");
  for (let m, pos = 0; (m = findFrom(open, html, pos));) {
    const gt = html.indexOf(">", m.index);
    const end = gt === -1 ? html.length : gt;
    // A quoted value may itself contain ">", so allow some text after the tag.
    const found = pattern.exec(html.slice(m.index, Math.min(end, m.index + MAX_TAG) + 2048));
    if (found) return found;
    pos = end + 1;
  }
  return null;
}

function metaTags(html) {
  const tags = [], open = /<meta\b/gi;
  for (let m, pos = 0; (m = findFrom(open, html, pos));) {
    const gt = html.indexOf(">", m.index);
    if (gt === -1) break;
    const attrs = new Map();
    const re = /(?<![a-zA-Z0-9_:-])([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
    for (const a of html.slice(m.index, gt + 1).matchAll(re)) attrs.set(a[1].toLowerCase(), a[2] ?? a[3] ?? a[4]);
    tags.push(attrs);
    pos = gt + 1;
  }
  return tags;
}

function metaContent(tags, attr, value) {
  const tag = tags.find((t) => (t.get(attr) || "").toLowerCase() === value && t.has("content"));
  return tag ? decodeHtmlEntities(tag.get("content")) : "";
}

function readJsonLd(html) {
  const types = [], open = /<script/gi, close = /<\/script>/gi;
  let valid = 0, invalid = 0;
  const collect = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { node.forEach(collect); return; }
    const type = node["@type"];
    if (type) types.push(...(Array.isArray(type) ? type : [type]).map(String));
    if (node["@graph"]) collect(node["@graph"]);
  };
  for (let m, pos = 0; (m = findFrom(open, html, pos));) {
    const gt = html.indexOf(">", m.index);
    if (gt === -1) break;
    pos = gt + 1;
    if (!/^<script[^>]+type=["']application\/ld\+json["']/i.test(html.slice(m.index, pos))) continue;
    const end = findFrom(close, html, pos);
    if (!end) break;
    try {
      const parsed = JSON.parse(html.slice(pos, end.index).trim());
      valid++;
      collect(parsed);
    } catch { invalid++; }
    pos = close.lastIndex;
  }
  return { valid, invalid, types: [...new Set(types)] };
}

function brandName(title, siteName, hostname) {
  if (siteName.length >= 2 && siteName.length <= 60) return siteName;
  const first = title.split(/\s+[|–—:-]\s+|:\s+|\s*\|\s*/)[0].trim();
  return first.length >= 2 && first.length <= 60 ? first : hostname;
}

function detectStack(html, headers) {
  const h = html.toLowerCase();
  const powered = (headers.get("x-powered-by") || "").toLowerCase();
  if (h.includes("cdn.shopify.com") || h.includes("shopify.theme") || headers.get("x-shopid")) return "Shopify";
  if (h.includes("/wp-content/") || h.includes("/wp-includes/") || h.includes("wp-json")) return "WordPress";
  if (h.includes("__next_data__") || h.includes("/_next/static/") || powered.includes("next.js")) return "Next.js";
  if (h.includes("data-wf-site") || h.includes("webflow.js") || h.includes("website-files.com")) return "Webflow";
  if (h.includes("framerusercontent.com") || h.includes("data-framer")) return "Framer";
  if (h.includes("squarespace.com") || h.includes("static1.squarespace")) return "Squarespace";
  return "Custom HTML / Web App";
}

/** Bot protection often answers 200 with a "checking your browser" page. That is not the site. */
function isChallengePage(html) {
  const head = html.slice(0, 6000);
  return /<title[^>]*>\s*(Just a moment\.{0,3}|Attention Required!?\s*\|\s*Cloudflare|Access Denied|Checking your browser|Verify you are human|Bot Verification)\s*<\/title>/i.test(head) ||
    /cf-browser-verification|challenge-platform|__cf_chl_opt|Enable JavaScript and cookies to continue/i.test(head);
}

/** True if the text has a [label](http...) Markdown link. */
function hasMarkdownLink(text) {
  for (let i = text.indexOf("]("), prev = -1; i !== -1; prev = i, i = text.indexOf("](", i + 1)) {
    const label = text.slice(Math.max(prev, text.lastIndexOf("]", i - 1)) + 1, i);
    const bracket = label.indexOf("[");
    if (bracket === -1 || bracket === label.length - 1) continue;
    const scheme = /^https?:\/\//.exec(text.slice(i + 2, i + 10));
    if (!scheme) continue;
    const start = i + 2 + scheme[0].length;
    const end = text.indexOf(")", start);
    if (end === -1) return false;
    if (end > start) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// robots.txt
// ---------------------------------------------------------------------------

/** Evaluates root access for each AI crawler. status is the HTTP status, 0 if unreachable. */
export function parseRobots(text, status) {
  const all = (state, rule) => AI_BOTS.map((b) => ({ ...b, status: state, rule }));
  if (status >= 500 || status === 0) return { groups: [], sitemaps: [], bots: all("unknown", "robots.txt unavailable (HTTP " + status + ")") };
  if (!text.trim()) return { groups: [], sitemaps: [], bots: all("default-allow", "No robots.txt found (default allow)") };

  const groups = [], sitemaps = [];
  let current = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === "sitemap" && value) sitemaps.push(value);
    else if (key === "user-agent") {
      if (!current || current.rules.length) groups.push((current = { agents: [], rules: [] }));
      current.agents.push(value.toLowerCase());
    } else if ((key === "disallow" || key === "allow") && current) current.rules.push({ type: key, path: value });
  }

  const evaluate = (bot) => {
    const exact = groups.filter((g) => g.agents.includes(bot.toLowerCase()));
    const target = exact.length ? exact : groups.filter((g) => g.agents.includes("*"));
    const matchedBy = exact.length ? bot : "*";
    if (!target.length) return { status: "default-allow", rule: "No matching User-agent group (default allow)" };
    let best = null; // the longest rule wins, and Allow wins a tie
    for (const r of target.flatMap((g) => g.rules)) {
      if (r.path !== "/" && r.path !== "/*") continue; // only rules for the whole site decide this check
      if (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.type === "allow")) best = r;
    }
    if (!best) {
      return exact.length ? { status: "allowed", rule: "Explicit group (" + bot + "), root allowed" }
        : { status: "default-allow", rule: "Allowed under User-agent: *" };
    }
    return best.type === "disallow" ? { status: "blocked", rule: "Disallow: " + best.path + " (under " + matchedBy + ")" }
      : { status: "allowed", rule: "Allow: " + best.path + " (under " + matchedBy + ")" };
  };
  return { groups, sitemaps, bots: AI_BOTS.map((b) => ({ ...b, ...evaluate(b.name) })) };
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

export function gradeFor(score) {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 45 ? "D" : "F";
}

/** Scans one public URL. Resolves to { ok: true, score, checks, ... } or { ok: false, code, error }. */
export async function scan(rawUrl, { fetchImpl = publicFetch, timeout = FETCH_TIMEOUT_MS } = {}) {
  const failure = (code, error, extra = {}) => ({ ok: false, engine: "local", version: VERSION, code, ...extra, error });
  let u;
  try { u = normalizeUrl(rawUrl); } catch (e) { return failure("INVALID_URL", e.message); }

  const [page, robots, llms] = await Promise.all([
    get(u.href, "text/html,application/xhtml+xml,*/*;q=0.8", fetchImpl, timeout),
    get(u.origin + "/robots.txt", "text/plain,*/*;q=0.5", fetchImpl, timeout),
    get(u.origin + "/llms.txt", "text/plain,text/markdown,*/*;q=0.5", fetchImpl, timeout),
  ]);
  if (page.status === 0) {
    if (page.error?.code === "EBLOCKED") return failure("BLOCKED_TARGET", page.error.message);
    if (page.error?.cause?.code === "ENOTFOUND") return failure("NOT_FOUND", "We can't find that website. Check the spelling.", { status: 0 });
    return failure("UNREACHABLE", "We couldn't reach " + u.href + " (" + describeError(page.error) + "). This is not a score.", { status: 0 });
  }
  if (!page.ok || isChallengePage(page.body)) {
    return failure("BLOCKED", "We couldn't read this page (HTTP " + page.status + "). A firewall or bot protection may be blocking the scan. This is not a score.", { status: page.status });
  }

  const html = page.body;
  const metas = metaTags(html);
  const title = decodeHtmlEntities(firstElement(html, "title") ?? "");
  const description = metaContent(metas, "name", "description");
  const metaRobots = metaContent(metas, "name", "robots");
  const xRobots = page.headers.get("x-robots-tag") || "";
  const ogTitle = metaContent(metas, "property", "og:title");
  const ogDesc = metaContent(metas, "property", "og:description");
  const ogImage = metaContent(metas, "property", "og:image");
  const canonical = (matchTag(html, "link", /^<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i) ??
    matchTag(html, "link", /^<link[^>]+href=["']([^"']+)["'][^>]+rel=["']canonical["']/i))?.[1].trim() ?? "";
  const h1 = decodeHtmlEntities(stripTags(firstElement(html, "h1") ?? ""));
  const lang = matchTag(html, "html", /^<html[^>]+lang=["']([^"']+)["']/i)?.[1].trim() ?? "";
  const text = stripTags(stripElements(stripElements(stripElements(html, "script"), "style"), "noscript"));
  const visibleChars = text.replace(/\s+/g, " ").trim().length;
  const ld = readJsonLd(html);

  const robotsDown = robots.status >= 500 || robots.status === 0;
  const robotsOk = robots.status === 200 && !/<html/i.test(robots.body.slice(0, 200));
  const crawl = parseRobots(robotsOk ? robots.body : "", robotsDown ? robots.status : robotsOk ? 200 : 404);
  const searchBots = crawl.bots.filter((b) => b.group === "search");
  const blockedBots = searchBots.filter((b) => b.status === "blocked");
  const allowedBots = searchBots.filter((b) => b.status === "allowed");

  // Up to three sitemaps declared in robots.txt, then the conventional location.
  const candidates = new Set();
  for (const declared of crawl.sitemaps.slice(0, 3)) {
    try { candidates.add(normalizeUrl(declared).href); } catch { /* not a public URL, skip it */ }
  }
  candidates.add(u.origin + "/sitemap.xml");
  let sitemapUrl = null, sitemapEntries = 0, sitemapStatus = 404;
  for (const candidate of candidates) {
    const res = await get(candidate, "application/xml,text/xml,*/*;q=0.5", fetchImpl, timeout);
    sitemapStatus = res.status;
    if (res.status === 200 && /<(urlset|sitemapindex)\b/i.test(res.body)) {
      sitemapUrl = candidate;
      sitemapEntries = (res.body.match(/<loc>/gi) || []).length;
      break;
    }
  }

  const llmsOk = llms.status === 200 && !/<html/i.test(llms.body.slice(0, 250)) && llms.body.trim().length > 40;
  const llmsHasH1 = llmsOk && /^#\s+.+/m.test(llms.body);
  const llmsHasLinks = llmsOk && hasMarkdownLink(llms.body);

  const checks = [];
  const add = (id, category, label, pts, maxPts, status, detail, fix) => checks.push({ id, category, label, pts, maxPts, status, detail, fix });
  const grade3 = (pts, max) => (pts === max ? "pass" : pts > 0 ? "warn" : "fail");

  const httpsOk = page.finalUrl.startsWith("https://");
  add("https", "Access", "HTTPS & HTTP 200 Reachability", httpsOk ? 8 : 4, 8, httpsOk ? "pass" : "warn",
    "HTTP " + page.status + " (TTFB " + page.ms + "ms, " + page.finalUrl + ")",
    "Serve your canonical URL over HTTPS with HTTP 200.");

  add("robots", "AI Crawlers", "Valid /robots.txt Present", robotsOk ? 8 : 0, 8, robotsOk ? "pass" : robotsDown ? "warn" : "fail",
    robotsOk ? "Found (" + robots.body.length + " bytes, " + crawl.groups.length + " rule groups)"
      : robotsDown ? "Could not fetch /robots.txt (HTTP " + robots.status + ")" : "Missing or returned HTML (HTTP " + robots.status + ")",
    "Publish a clean RFC 9309 /robots.txt with AI search crawler access and a Sitemap pointer.");

  if (robotsDown) {
    add("ai-bots", "AI Crawlers", "7 AI Search Crawlers Allowed", 0, 14, "warn",
      "Unknown — /robots.txt returned HTTP " + robots.status + " (not scored as pass)",
      "Fix /robots.txt server error so AI crawlers can read your crawl policy.");
  } else {
    add("ai-bots", "AI Crawlers", "7 AI Search Crawlers Allowed", Math.round(14 * (1 - blockedBots.length / SEARCH_BOT_COUNT)), 14,
      !blockedBots.length ? "pass" : blockedBots.length <= 2 ? "warn" : "fail",
      !blockedBots.length ? "0 of 7 AI search crawlers blocked (" + allowedBots.length + " explicitly allowed; training bots listed separately)"
        : blockedBots.length + " blocked: " + blockedBots.map((b) => b.name).join(", "),
      "Unblock OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-SearchBot, Claude-User, PerplexityBot, and Perplexity-User while keeping private Disallow rules.");
  }

  const llmsPts = !llmsOk ? 0 : llmsHasH1 && llmsHasLinks ? 14 : 8;
  add("llms-txt", "AI Context", "/llms.txt Machine-Readable Directory", llmsPts, 14, grade3(llmsPts, 14),
    llmsOk ? "Live (" + llms.body.length + " chars; H1: " + (llmsHasH1 ? "yes" : "no") + ", markdown links: " + (llmsHasLinks ? "yes" : "no") + ")"
      : "Not found (HTTP " + llms.status + ") — optional directory for AI tools & agents that read /llms.txt",
    "Deploy a spec-compliant /llms.txt giving AI tools and agents a clean directory of your key pages.");

  const noindex = /\b(noindex|noai|noimageai)\b/.test((metaRobots + " " + xRobots).toLowerCase());
  add("noai", "AI Crawlers", "No noindex / noai Meta or Header Block", noindex ? 0 : 6, 6, noindex ? "fail" : "pass",
    noindex ? "Blocked by directive: " + (metaRobots || xRobots) : "No noindex or noai directive found",
    "Remove noindex/noai from public pages you want AI search engines to index.");

  const ssrPts = visibleChars >= 400 ? 10 : visibleChars >= 120 ? 5 : 0;
  add("ssr", "Content", "Server-Rendered Readable Text (Anti-SPA Trap)", ssrPts, 10, grade3(ssrPts, 10),
    visibleChars + " visible text characters in initial HTML (no JS execution)",
    "Pre-render or SSR your core copy so crawlers that do not run heavy JS can read your page.");

  if (!ld.valid && page.truncated) {
    add("jsonld", "Schema", "Valid JSON-LD Structured Data", 5, 10, "warn",
      "HTML exceeded 2MB scan limit; could not verify full document for JSON-LD",
      "Place your primary Organization and WebSite JSON-LD inside <head> so crawlers read it early.");
  } else {
    const ldPts = !ld.valid ? 0 : ld.types.length >= 2 ? 10 : 6;
    add("jsonld", "Schema", "Valid JSON-LD Structured Data", ldPts, 10, grade3(ldPts, 10),
      ld.valid ? ld.valid + " valid block(s): " + (ld.types.join(", ") || "untyped") + (ld.invalid ? " (" + ld.invalid + " invalid)" : "")
        : 'No JSON-LD <script type="application/ld+json"> found',
      "Add validated Organization and WebSite (plus Product/SoftwareApplication if applicable) JSON-LD in <head>.");
  }

  add("sitemap", "Discovery", "XML Sitemap (robots.txt or /sitemap.xml)", sitemapUrl ? 6 : 0, 6, sitemapUrl ? "pass" : "fail",
    sitemapUrl ? "Valid XML sitemap at " + sitemapUrl + " (" + sitemapEntries + " entries)" : "Missing or invalid XML (last status HTTP " + sitemapStatus + ")",
    "Publish an XML sitemap and declare Sitemap: <url> inside /robots.txt.");

  const titlePts = title.length >= 15 && title.length <= 75 ? 5 : title ? 2 : 0;
  add("title", "Metadata", "Clear <title> Tag (15–75 chars)", titlePts, 5, grade3(titlePts, 5),
    title ? '"' + title.slice(0, 80) + '" (' + title.length + " chars)" : "Missing <title>",
    "Write a concise 15–75 character title stating brand + category clearly.");

  const descPts = description.length >= 50 && description.length <= 170 ? 5 : description ? 2 : 0;
  add("description", "Metadata", "Meta Description (50–170 chars)", descPts, 5, grade3(descPts, 5),
    description ? '"' + description.slice(0, 90) + (description.length > 90 ? "..." : "") + '" (' + description.length + " chars)" : "Missing meta description",
    "Add a 50–170 character factual summary that search engines can quote cleanly.");

  add("canonical", "Metadata", "Canonical Link Tag", canonical ? 4 : 0, 4, canonical ? "pass" : "warn",
    canonical || 'Missing <link rel="canonical">',
    'Set <link rel="canonical" href="' + u.origin + u.pathname + '">.');

  add("h1", "Content", "Clear Primary <h1> Heading", h1 ? 4 : 0, 4, h1 ? "pass" : "warn",
    h1 ? '"' + h1.slice(0, 80) + '"' : "No <h1> found in initial HTML",
    "Include a single descriptive <h1> explaining what your product or service does.");

  const ogIsSvg = /\.svg(\?|$)/i.test(ogImage); // X/Twitter cards do not render SVG
  const ogOk = Boolean(ogTitle && ogDesc && ogImage && !ogIsSvg);
  add("og", "Metadata", "Open Graph Card (PNG/JPG og:image)", ogOk ? 3 : ogTitle || ogImage ? 1 : 0, 3, ogOk ? "pass" : "warn",
    ogOk ? "Complete (title, description, non-SVG image)"
      : ogIsSvg ? "og:image is SVG — X/Twitter cards do not render SVG (use 1200x630 PNG/JPG)"
      : "Missing: " + [!ogTitle && "og:title", !ogDesc && "og:description", !ogImage && "og:image"].filter(Boolean).join(", "),
    "Add og:title, og:description, and a 1200x630 PNG/JPG og:image.");

  add("lang", "Metadata", "HTML lang Attribute", lang ? 3 : 0, 3, lang ? "pass" : "warn",
    lang ? 'lang="' + lang + '"' : "Missing lang attribute on <html>",
    'Add lang="en" (or your primary locale) to <html>.');

  const score = checks.reduce((sum, c) => sum + c.pts, 0);
  const count = (status) => checks.filter((c) => c.status === status).length;
  const open = checks.filter((c) => c.status !== "pass").sort((a, b) => (b.maxPts - b.pts) - (a.maxPts - a.pts));
  return {
    ok: true,
    engine: "local",
    version: VERSION,
    scannedAt: new Date().toISOString(),
    truncated: page.truncated,
    url: u.href,
    finalUrl: page.finalUrl,
    hostname: u.hostname,
    brand: brandName(title, metaContent(metas, "property", "og:site_name"), u.hostname),
    score,
    grade: gradeFor(score),
    ttfbMs: page.ms,
    stack: detectStack(html, page.headers),
    summary: {
      passed: count("pass"),
      warnings: count("warn"),
      failed: count("fail"),
      blockedAiBots: blockedBots.length,
      hasLlmsTxt: llmsOk,
      hasSitemap: Boolean(sitemapUrl),
      sitemapUrl,
      jsonLdTypes: ld.types,
      visibleChars,
    },
    aiBots: crawl.bots,
    checks,
    topPriorities: open.slice(0, 5).map((c) => ({ id: c.id, label: c.label, missingPts: c.maxPts - c.pts, fix: c.fix, status: c.status })),
  };
}
