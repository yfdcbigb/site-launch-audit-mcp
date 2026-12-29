// Read-only HTTP GET for auditing public websites. Zero dependencies, Node.js 18+. MIT.
// Differences from the global fetch():
//   - only http(s) URLs without credentials
//   - internal targets are refused, by name, by literal address and by what the name resolves to.
//     The check runs inside the connection's own DNS lookup, so the address that was checked is
//     the address that is used (no DNS rebinding gap).
//   - redirects are never followed; the caller has to validate and request every hop itself
//   - the decoded body is cut off at maxBytes
// This file is identical in aeo-fixer-cli, inboxfix-cli, headerfix-cli and site-launch-audit-mcp.
import { lookup as dnsLookup } from "node:dns";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { createBrotliDecompress, createGunzip, createInflate, constants as zlib } from "node:zlib";

export const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

const blocked = (message) => Object.assign(new Error(message), { code: "EBLOCKED" });

// Special-purpose IPv4 ranges (IANA registry), as [first address, prefix length].
const BLOCKED_V4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
].map(([ip, bits]) => [v4Number(ip), 2 ** (32 - bits)]);

function v4Number(ip) {
  return ip.split(".").reduce((n, part) => n * 256 + Number(part), 0);
}

function v6Groups(ip) {
  // The URL parser gives one canonical spelling, including for ::ffff:127.0.0.1.
  const text = new URL("http://[" + ip.replace(/%.*$/, "") + "]/").hostname.slice(1, -1);
  const [head, tail] = text.split("::").map((part) => (part ? part.split(":") : []));
  const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return groups.map((g) => parseInt(g, 16));
}

/** True for loopback, private, link-local, reserved, documentation and multicast addresses. */
export function isBlockedAddress(ip) {
  if (isIP(ip) === 4) {
    const n = v4Number(ip);
    return BLOCKED_V4.some(([first, size]) => n >= first && n < first + size);
  }
  if (isIP(ip) !== 6) return true;
  const g = v6Groups(ip);
  const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff; // ::ffff:a.b.c.d
  const nat64 = g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0); // 64:ff9b::a.b.c.d
  if (mapped || nat64) return isBlockedAddress([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join("."));
  if ((g[0] & 0xe000) !== 0x2000) return true; // only 2000::/3 is global unicast
  return g[0] === 0x2002 || (g[0] === 0x2001 && (g[1] < 0x200 || g[1] === 0xdb8)) || (g[0] === 0x3fff && g[1] < 0x1000);
}

/** Checks everything that can be checked without DNS. Returns a URL, or throws. */
export function assertPublicUrl(input) {
  const url = new URL(input);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw blocked("Only http:// and https:// URLs are supported");
  if (url.username || url.password) throw blocked("URLs with embedded credentials are not supported");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  const internalName = !host || host === "localhost" || /\.(?:localhost|local|internal)$/.test(host);
  if (internalName || (isIP(host) && isBlockedAddress(host))) {
    throw blocked("Refusing to connect to " + (host || "an empty host") + ": private, loopback and internal addresses are not allowed");
  }
  return url;
}

/** dns.lookup() that fails if any returned address is not public. The last two parameters exist for tests. */
export function guardedLookup(hostname, options, callback, lookupImpl = dnsLookup, isBlocked = isBlockedAddress) {
  lookupImpl(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    const bad = addresses.find((a) => isBlocked(a.address));
    if (bad) return callback(blocked("Refusing to connect to " + hostname + ": it resolves to the private or reserved address " + bad.address));
    if (options.all) callback(null, addresses);
    else callback(null, addresses[0].address, addresses[0].family);
  });
}

const DECODERS = { gzip: createGunzip, "x-gzip": createGunzip, deflate: createInflate, br: createBrotliDecompress };

function readBody(res, maxBytes, toError) {
  return new Promise((resolve, reject) => {
    const encoding = (res.headers["content-encoding"] || "").trim().toLowerCase();
    const decoder = DECODERS[encoding];
    if (encoding && encoding !== "identity" && !decoder) {
      res.destroy();
      return reject(new Error("unsupported content-encoding " + encoding.slice(0, 40)));
    }
    const flush = encoding === "br" ? {} : { finishFlush: zlib.Z_SYNC_FLUSH }; // tolerate a cut-off tail, as browsers do
    const stream = decoder ? res.pipe(decoder(flush)) : res;
    const chunks = [];
    let total = 0;
    const finish = (truncated) => resolve({ bytes: Buffer.concat(chunks), truncated });
    const fail = (e) => { res.destroy(); reject(toError(e)); };
    stream.on("data", (chunk) => {
      const room = maxBytes - total;
      total += chunk.length;
      if (total <= maxBytes) { chunks.push(chunk); return; }
      chunks.push(chunk.subarray(0, room));
      finish(true);
      stream.destroy();
      res.destroy();
    });
    stream.on("end", () => finish(false));
    stream.on("error", fail);
    if (decoder) res.on("error", fail);
  });
}

/**
 * One GET request. Resolves to a small fetch()-like response:
 *   { status, headers: Headers, truncated, text(), body: { cancel() } }
 * Network failures reject with TypeError("fetch failed") and the original error as cause.
 * lookupImpl and isBlocked exist for tests; no audit, option or environment variable sets them.
 */
export function publicFetch(input, { headers = {}, signal, maxBytes = DEFAULT_MAX_BYTES, lookupImpl, isBlocked } = {}) {
  return new Promise((resolve, reject) => {
    const url = assertPublicUrl(input);
    signal?.throwIfAborted();
    const toError = (e) => (signal?.aborted ? signal.reason
      : e?.code === "EBLOCKED" ? e
      : Object.assign(new TypeError("fetch failed"), { cause: e }));
    const req = (url.protocol === "https:" ? https : http).request(url, {
      agent: false, // a fresh connection every time, so every request goes through guardedLookup
      headers: { "accept-encoding": "gzip", ...headers },
      lookup: (hostname, options, callback) => guardedLookup(hostname, options, callback, lookupImpl, isBlocked),
      signal,
    });
    req.on("error", (e) => reject(toError(e)));
    req.on("close", () => reject(toError(new Error("connection closed")))); // no effect once settled
    req.on("response", (res) => {
      const head = new Headers();
      for (let i = 0; i < res.rawHeaders.length; i += 2) {
        try { head.append(res.rawHeaders[i], res.rawHeaders[i + 1]); } catch { /* not a legal header, ignore it */ }
      }
      res.on("error", () => {}); // an aborted response nobody reads must not crash the process
      const response = {
        status: res.statusCode,
        headers: head,
        truncated: false,
        async text() {
          const { bytes, truncated } = await readBody(res, maxBytes, toError);
          response.truncated = truncated;
          return new TextDecoder().decode(bytes);
        },
        body: { cancel: async () => { res.destroy(); } },
      };
      resolve(response);
    });
    req.end();
  });
}
