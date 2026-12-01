// Zero-dependency IPv4/IPv6 CIDR parser, metadata/reserved range matcher, and DNS-rebinding guard.
import { lookup } from 'node:dns/promises';
import { Errors } from './errors.js';

export interface DnsAddress {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsAddress[]>;

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const RESERVED_HOSTNAME_SUFFIXES = ['.localhost', '.local', '.internal'];

function stripZoneAndBrackets(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  const pct = h.indexOf('%');
  if (pct >= 0) h = h.slice(0, pct);
  return h.replace(/\.+$/, '');
}

/**
 * Parse dotted-quad, short dotted (e.g. 127.1), decimal integer (2130706433),
 * octal (0177.0.0.1), and hex (0x7f.0.0.1, 0x7f000001) IPv4 literals into uint32.
 */
export function parseIpv4(host: string): number | null {
  const h = stripZoneAndBrackets(host);
  if (!h) return null;
  if (!/^(\d+|0x[0-9a-f]+|0[0-7]*)(\.(\d+|0x[0-9a-f]+|0[0-7]*)){0,3}$/i.test(h)) {
    return null;
  }

  const parts = h.split('.');
  const vals = parts.map((p) => {
    if (/^0x/i.test(p)) return Number.parseInt(p, 16);
    if (p.length > 1 && p.startsWith('0')) {
      if (!/^[0-7]+$/.test(p)) return Number.NaN;
      return Number.parseInt(p, 8);
    }
    return Number.parseInt(p, 10);
  });

  if (vals.some((v) => !Number.isFinite(v) || v < 0)) return null;

  if (vals.length === 1) {
    if (vals[0] > 0xffffffff) return null;
    return vals[0] >>> 0;
  }
  if (vals.length === 2) {
    if (vals[0] > 0xff || vals[1] > 0xffffff) return null;
    return (((vals[0] << 24) | vals[1]) >>> 0);
  }
  if (vals.length === 3) {
    if (vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff) return null;
    return (((vals[0] << 24) | (vals[1] << 16) | vals[2]) >>> 0);
  }
  if (vals.some((v) => v > 0xff)) return null;
  return (((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]) >>> 0);
}

/** Parse standard, compressed (::), or IPv4-embedded IPv6 literals into 128-bit BigInt. */
export function parseIpv6(host: string): bigint | null {
  const h = stripZoneAndBrackets(host);
  if (!h || !h.includes(':')) return null;

  // Handle embedded trailing IPv4 (e.g. ::ffff:127.0.0.1 or 64:ff9b::127.0.0.1)
  let work = h;
  const lastColon = work.lastIndexOf(':');
  const tail = work.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblIdx = work.indexOf('::');
  if (dblIdx !== -1 && work.indexOf('::', dblIdx + 2) !== -1) return null;

  let groups: string[];
  if (dblIdx !== -1) {
    const left = work.slice(0, dblIdx).split(':').filter(Boolean);
    const right = work.slice(dblIdx + 2).split(':').filter(Boolean);
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = work.split(':');
  }

  if (groups.length !== 8) return null;

  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    out = (out << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return out;
}

function inIpv4Cidr(ip: number, network: number, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ip & mask) === (network & mask);
}

export function isMetadataIpv4(ip: number): boolean {
  // 169.254.0.0/16 (IMDS 169.254.169.254, ECS 169.254.170.2) and 100.100.100.200 (Alibaba IMDS)
  return inIpv4Cidr(ip, 0xa9fe0000, 16) || ip === 0x646464c8;
}

export function isPrivateOrReservedIpv4(ip: number): boolean {
  return (
    inIpv4Cidr(ip, 0x00000000, 8) || // 0.0.0.0/8 (this network)
    inIpv4Cidr(ip, 0x0a000000, 8) || // 10.0.0.0/8 (RFC1918)
    inIpv4Cidr(ip, 0x64400000, 10) || // 100.64.0.0/10 (CGNAT)
    inIpv4Cidr(ip, 0x7f000000, 8) || // 127.0.0.0/8 (loopback)
    inIpv4Cidr(ip, 0xa9fe0000, 16) || // 169.254.0.0/16 (link-local / cloud metadata)
    inIpv4Cidr(ip, 0xac100000, 12) || // 172.16.0.0/12 (RFC1918)
    inIpv4Cidr(ip, 0xc0000000, 24) || // 192.0.0.0/24 (IETF protocol)
    inIpv4Cidr(ip, 0xc0000200, 24) || // 192.0.2.0/24 (TEST-NET-1)
    inIpv4Cidr(ip, 0xc0a80000, 16) || // 192.168.0.0/16 (RFC1918)
    inIpv4Cidr(ip, 0xc6120000, 15) || // 198.18.0.0/15 (benchmarking)
    inIpv4Cidr(ip, 0xc6336400, 24) || // 198.51.100.0/24 (TEST-NET-2)
    inIpv4Cidr(ip, 0xcb007100, 24) || // 203.0.113.0/24 (TEST-NET-3)
    inIpv4Cidr(ip, 0xe0000000, 4) || // 224.0.0.0/4 (multicast)
    inIpv4Cidr(ip, 0xf0000000, 4) // 240.0.0.0/4 (reserved + 255.255.255.255)
  );
}

function inIpv6Prefix(ip: bigint, prefixVal: bigint, prefixBits: number): boolean {
  const shift = BigInt(128 - prefixBits);
  return (ip >> shift) === (prefixVal >> shift);
}

export function isMetadataIpv6(ip: bigint): boolean {
  // IPv4-mapped ::ffff:0:0/96, IPv4-translated ::ffff:0:0:0/96, IPv4-compatible ::/96, or NAT64 64:ff9b::/96 carrying metadata IPv4
  if (
    inIpv6Prefix(ip, 0x00000000000000000000ffff00000000n, 96) ||
    inIpv6Prefix(ip, 0x0000000000000000ffff000000000000n, 96) ||
    inIpv6Prefix(ip, 0x00000000000000000000000000000000n, 96) ||
    inIpv6Prefix(ip, 0x0064ff9b000000000000000000000000n, 96)
  ) {
    const low32 = Number(ip & 0xffffffffn);
    if (isMetadataIpv4(low32)) return true;
  }
  // 6to4 2002::/16 (bits 16..47 carry embedded IPv4)
  if (inIpv6Prefix(ip, 0x20020000000000000000000000000000n, 16)) {
    const embedded32 = Number((ip >> 80n) & 0xffffffffn);
    if (isMetadataIpv4(embedded32)) return true;
  }
  return false;
}

export function isPrivateOrReservedIpv6(ip: bigint): boolean {
  if (ip === 0n || ip === 1n) return true; // ::/128, ::1/128
  // IPv4-mapped ::ffff:0:0/96
  if (inIpv6Prefix(ip, 0x00000000000000000000ffff00000000n, 96)) {
    return isPrivateOrReservedIpv4(Number(ip & 0xffffffffn));
  }
  // SIIT IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
  if (inIpv6Prefix(ip, 0x0000000000000000ffff000000000000n, 96)) {
    return isPrivateOrReservedIpv4(Number(ip & 0xffffffffn));
  }
  // IPv4-compatible ::/96 (excluding :: and ::1 already caught)
  if (inIpv6Prefix(ip, 0n, 96)) {
    return isPrivateOrReservedIpv4(Number(ip & 0xffffffffn));
  }
  // NAT64 64:ff9b::/96 and local NAT64 64:ff9b:1::/48
  if (inIpv6Prefix(ip, 0x0064ff9b000000000000000000000000n, 96)) {
    return isPrivateOrReservedIpv4(Number(ip & 0xffffffffn));
  }
  if (inIpv6Prefix(ip, 0x0064ff9b000100000000000000000000n, 48)) return true;
  // 6to4 2002::/16 (bits 16..47 carry embedded IPv4)
  if (inIpv6Prefix(ip, 0x20020000000000000000000000000000n, 16)) {
    return isPrivateOrReservedIpv4(Number((ip >> 80n) & 0xffffffffn));
  }
  // Teredo 2001:0000::/32 (tunneling, deny by default)
  if (inIpv6Prefix(ip, 0x20010000000000000000000000000000n, 32)) return true;

  return (
    inIpv6Prefix(ip, 0x01000000000000000000000000000000n, 64) || // 100::/64 discard
    inIpv6Prefix(ip, 0x20010db8000000000000000000000000n, 32) || // 2001:db8::/32 doc
    inIpv6Prefix(ip, 0xfc000000000000000000000000000000n, 7) || // fc00::/7 ULA
    inIpv6Prefix(ip, 0xfe800000000000000000000000000000n, 10) || // fe80::/10 link-local
    inIpv6Prefix(ip, 0xfec00000000000000000000000000000n, 10) || // fec0::/10 deprecated site-local
    inIpv6Prefix(ip, 0xff000000000000000000000000000000n, 8) // ff00::/8 multicast
  );
}

export function isMetadataHostname(hostname: string): boolean {
  const h = stripZoneAndBrackets(hostname);
  return METADATA_HOSTS.has(h);
}

export function assertSafeIpLiteral(ipOrHost: string, allowPrivate = false, context = 'host'): void {
  const h = stripZoneAndBrackets(ipOrHost);
  if (isMetadataHostname(h)) {
    throw Errors.policy(`SSRF denied: metadata ${context} ${h}`);
  }

  const v4 = parseIpv4(h);
  if (v4 !== null) {
    if (isMetadataIpv4(v4)) {
      throw Errors.policy(`SSRF denied: metadata ${context} ${h}`);
    }
    if (!allowPrivate && isPrivateOrReservedIpv4(v4)) {
      throw Errors.policy(`SSRF denied: loopback/private ${context} ${h} (allowlist required)`);
    }
    return;
  }

  const v6 = parseIpv6(h);
  if (v6 !== null) {
    if (isMetadataIpv6(v6)) {
      throw Errors.policy(`SSRF denied: metadata IPv6 ${context} ${h}`);
    }
    if (!allowPrivate && isPrivateOrReservedIpv6(v6)) {
      throw Errors.policy(`SSRF denied: loopback/private IPv6 ${context} ${h} (allowlist required)`);
    }
  }
}

export function checkSsrfUrl(url: string, allowPrivate = false): URL {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw Errors.policy(`invalid URL: ${url.slice(0, 128)}`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw Errors.policy(`URL scheme denied: ${u.protocol}`);
  }
  if (u.username || u.password) {
    throw Errors.policy('SSRF denied: credentials in URL (use credential broker)');
  }

  const host = stripZoneAndBrackets(u.hostname);
  if (isMetadataHostname(host)) {
    throw Errors.policy(`SSRF denied: metadata host ${host}`);
  }
  if (host === 'localhost' || RESERVED_HOSTNAME_SUFFIXES.some((s) => host.endsWith(s))) {
    if (host.endsWith('.internal')) {
      throw Errors.policy(`SSRF denied: internal/metadata host ${host}`);
    }
    if (!allowPrivate) {
      throw Errors.policy(`SSRF denied: loopback/private host ${host} (allowlist required)`);
    }
  }

  assertSafeIpLiteral(host, allowPrivate, 'host');
  return u;
}

export async function defaultDnsLookup(hostname: string): Promise<DnsAddress[]> {
  const res = await lookup(hostname, { all: true, verbatim: true });
  return res.map((r) => ({ address: r.address, family: r.family }));
}

export async function resolveAndCheckSsrfUrl(
  url: string,
  opts?: { allowPrivate?: boolean; lookupFn?: DnsLookupFn },
): Promise<URL> {
  const allowPrivate = opts?.allowPrivate ?? false;
  const u = checkSsrfUrl(url, allowPrivate);
  const host = stripZoneAndBrackets(u.hostname);

  // Skip DNS lookup for literal IPs (already validated synchronously)
  if (parseIpv4(host) !== null || parseIpv6(host) !== null) {
    return u;
  }

  const fn = opts?.lookupFn ?? defaultDnsLookup;
  let records: DnsAddress[];
  try {
    records = await fn(host);
  } catch (e) {
    throw Errors.policy(`SSRF denied: DNS resolution failed for ${host}: ${(e as Error).message}`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw Errors.policy(`SSRF denied: DNS returned no addresses for ${host}`);
  }

  for (const rec of records) {
    assertSafeIpLiteral(rec.address, allowPrivate, `resolved IP for ${host}`);
  }
  return u;
}
