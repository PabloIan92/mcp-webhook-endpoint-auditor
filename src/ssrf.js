// SSRF protection for outbound webhook probes.
// Fail-closed by design: anything that cannot be positively proven public is blocked,
// including unparseable addresses, empty DNS results, and DNS resolution errors.

import dns from "node:dns";
import net from "node:net";

export const SSRF_BLOCKED = "SSRF_BLOCKED";
export const INVALID_URL = "INVALID_URL";

const FORBIDDEN_HOSTNAME_EXACT = new Set([
  "localhost",
  "metadata.google.internal",
  "0.0.0.0"
]);

const FORBIDDEN_HOSTNAME_SUFFIXES = [".localhost", ".local", ".internal"];

// [start, end] 32-bit bounds for every private/reserved IPv4 range that must be blocked.
const IPV4_RANGE_TABLE = [
  ["0.0.0.0", "0.255.255.255"],       // "this network" / unspecified source (0.0.0.0/8)
  ["10.0.0.0", "10.255.255.255"],     // private (RFC 1918)
  ["100.64.0.0", "100.127.255.255"],  // carrier-grade NAT (RFC 6598)
  ["127.0.0.0", "127.255.255.255"],   // loopback
  ["169.254.0.0", "169.254.255.255"], // link-local / cloud metadata (169.254.169.254)
  ["172.16.0.0", "172.31.255.255"],   // private (RFC 1918)
  ["192.0.0.0", "192.0.0.255"],       // IETF protocol assignments
  ["192.0.2.0", "192.0.2.255"],       // TEST-NET-1
  ["192.168.0.0", "192.168.255.255"], // private (RFC 1918)
  ["198.18.0.0", "198.19.255.255"],   // benchmarking (RFC 2544)
  ["198.51.100.0", "198.51.100.255"], // TEST-NET-2
  ["203.0.113.0", "203.0.113.255"],   // TEST-NET-3
  ["224.0.0.0", "239.255.255.255"],   // multicast
  ["240.0.0.0", "255.255.255.255"]    // reserved + broadcast
].map(([start, end]) => ({ start: ipv4ToInt(start), end: ipv4ToInt(end) }));

function ipv4ToInt(ip) {
  const [a, b, c, d] = ip.split(".").map((octet) => Number.parseInt(octet, 10));
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

function parseIpv4(ip) {
  const octets = String(ip).split(".");
  if (octets.length !== 4) return null;
  let value = 0;
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet)) return null;
    const n = Number.parseInt(octet, 10);
    if (n > 255) return null;
    value = (value << 8) | n;
  }
  return value >>> 0;
}

function isPrivateOrReservedIpv4(ip) {
  const value = parseIpv4(ip);
  if (value === null) return true; // fail closed on non-parseable dotted input
  return IPV4_RANGE_TABLE.some(({ start, end }) => value >= start && value <= end);
}

// Expands an IPv6 string into its 8 16-bit groups. Handles compressed "::" notation,
// zone indexes, and embedded dotted-quad IPv4 (e.g. "::ffff:127.0.0.1").
function expandIpv6Groups(ip) {
  let address = ip;
  let embeddedIpv4 = null;

  const dottedMatch = address.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dottedMatch) {
    embeddedIpv4 = dottedMatch[1];
    const [o1, o2, o3, o4] = embeddedIpv4.split(".").map((o) => Number.parseInt(o, 10));
    address =
      address.slice(0, address.length - embeddedIpv4.length) +
      ((o1 << 8) | o2).toString(16) +
      ":" +
      ((o3 << 8) | o4).toString(16);
  }

  if (address.includes("%")) {
    address = address.slice(0, address.indexOf("%")); // drop zone index (fe80::1%eth0)
  }

  const doubleColonParts = address.split("::");
  if (doubleColonParts.length > 2) return null; // more than one "::" is invalid

  let head;
  let tail;
  if (doubleColonParts.length === 2) {
    head = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
    tail = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
  } else {
    head = address.split(":");
    tail = [];
  }

  if (head.length + tail.length > 8) return null;
  const filler = new Array(8 - head.length - tail.length).fill("0");
  const groups = [...head, ...filler, ...tail].map((group) => Number.parseInt(group, 16));
  if (groups.some((group) => !Number.isInteger(group) || Number.isNaN(group) || group < 0 || group > 0xffff)) {
    return null;
  }
  return { groups, embeddedIpv4 };
}

function isPrivateOrReservedIpv6(ip) {
  const parsed = expandIpv6Groups(ip);
  if (!parsed) return true; // fail closed on invalid notation
  const { groups, embeddedIpv4 } = parsed;

  if (groups.every((group) => group === 0)) return true;                                    // "::" (unspecified)
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) return true;     // "::1" (loopback)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;                                         // fc00::/7 (unique local)
  if ((groups[0] & 0xffc0) === 0xfe80) return true;                                         // fe80::/10 (link-local)
  if ((groups[0] & 0xff00) === 0xff00) return true;                                         // ff00::/8 (multicast)
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;                            // 2001:db8::/32 (documentation)

  // IPv4-mapped IPv6 (::ffff:0:0/96): check the embedded IPv4 against the IPv4 table.
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const mapped = `${(groups[6] >> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >> 8) & 0xff}.${groups[7] & 0xff}`;
    if (isPrivateOrReservedIpv4(mapped)) return true;
  }

  // Belt-and-braces: any IPv6 notation carrying an embedded dotted-quad IPv4.
  if (embeddedIpv4 && isPrivateOrReservedIpv4(embeddedIpv4)) return true;

  return false;
}

/**
 * Returns true if the given IP string (IPv4 or IPv6, any notation) is private,
 * reserved, loopback, link-local, multicast, documentation, or otherwise unsafe
 * to send webhook probes to. Unknown/unparseable inputs fail closed (true).
 */
export function isPrivateOrReservedIp(ip) {
  if (typeof ip !== "string" || ip.trim() === "") return true;
  const candidate = ip.trim().toLowerCase();
  const version = net.isIP(candidate);
  if (version === 4) return isPrivateOrReservedIpv4(candidate);
  if (version === 6) return isPrivateOrReservedIpv6(candidate);
  return true; // unknown format -> fail closed
}

function isForbiddenHostname(hostname) {
  if (FORBIDDEN_HOSTNAME_EXACT.has(hostname)) return true;
  return FORBIDDEN_HOSTNAME_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

function makeError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function redactUrlForMessage(value, maxLength = 120) {
  const raw = String(value);
  try {
    const parsed = new URL(raw.trim());
    if (parsed.username !== "" || parsed.password !== "") {
      return `${parsed.protocol}//***credentials-redacted***${parsed.host}${parsed.pathname}`;
    }
  } catch {
    // not parseable; fall through to truncation
  }
  return raw.length > maxLength ? `${raw.slice(0, maxLength)}…` : raw;
}

/**
 * Validates a webhook URL for safe outbound probing (SSRF gate).
 *
 * Throws an Error with `code` "INVALID_URL" (unparseable/empty input) or
 * "SSRF_BLOCKED" (bad scheme, embedded credentials, forbidden hostname,
 * private/reserved IP literal, or DNS resolving to any private/reserved IP).
 *
 * @returns {Promise<{ url: string, hostname: string, resolvedIps: string[] }>}
 */
export async function assertSafeWebhookUrl(rawUrl, options = {}) {
  const lookupFn = options.lookupFn ?? dns.promises.lookup;

  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    throw makeError(INVALID_URL, "Webhook URL must be a non-empty string.");
  }

  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    throw makeError(INVALID_URL, `Invalid webhook URL: ${redactUrlForMessage(rawUrl)}`);
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw makeError(SSRF_BLOCKED, `Blocked webhook scheme "${url.protocol}" — only http: and https: are allowed.`);
  }

  if (url.username !== "" || url.password !== "") {
    throw makeError(SSRF_BLOCKED, "Blocked webhook URL with embedded credentials (user:password@host).");
  }

  const hostname = url.hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();

  if (isForbiddenHostname(hostname)) {
    throw makeError(SSRF_BLOCKED, `Blocked forbidden webhook hostname "${hostname}".`);
  }

  // WHATWG URL normalizes decimal/hex IPv4 variants ("http://2130706433") to dotted
  // form, but guard explicitly against any all-numeric host that is not a parseable IP.
  if (/^[\d.]+$/.test(hostname) && net.isIP(hostname) === 0) {
    throw makeError(SSRF_BLOCKED, `Blocked obfuscated numeric webhook host "${hostname}".`);
  }

  const ipVersion = net.isIP(hostname);
  if (ipVersion !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      throw makeError(SSRF_BLOCKED, `Blocked private/reserved IP literal in webhook URL: ${hostname}.`);
    }
    return { url: url.toString(), hostname, resolvedIps: [hostname] };
  }

  let resolved;
  try {
    resolved = await lookupFn(hostname, { all: true });
  } catch {
    throw makeError(SSRF_BLOCKED, `Blocked webhook hostname "${hostname}" — DNS resolution failed (fail-closed).`);
  }

  const resolvedIps = (Array.isArray(resolved) ? resolved : [])
    .map((entry) => (typeof entry === "string" ? entry : entry?.address))
    .filter((address) => typeof address === "string" && address.trim() !== "")
    .map((address) => address.trim());

  if (resolvedIps.length === 0) {
    throw makeError(SSRF_BLOCKED, `Blocked webhook hostname "${hostname}" — DNS resolved to zero addresses.`);
  }

  for (const ip of resolvedIps) {
    if (isPrivateOrReservedIp(ip)) {
      throw makeError(SSRF_BLOCKED, `Blocked webhook hostname "${hostname}" — resolves to private/reserved IP ${ip}.`);
    }
  }

  return { url: url.toString(), hostname, resolvedIps };
}
