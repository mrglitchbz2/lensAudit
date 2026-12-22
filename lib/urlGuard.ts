import net from 'node:net';

export interface UrlValidationResult {
  allowed: boolean;
  normalizedUrl?: string;
  hostname?: string;
  reason?: string;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const ALLOWED_PORTS = new Set(['', '80', '443']);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8) | n;
  }
  return value >>> 0;
}

function inCidr(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return true;
  const blockedRanges: Array<[string, number]> = [
    ['0.0.0.0', 8],       // "This host on this network"
    ['10.0.0.0', 8],      // RFC1918 private
    ['100.64.0.0', 10],   // Carrier-grade NAT
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local / cloud metadata
    ['172.16.0.0', 12],   // RFC1918 private
    ['192.0.0.0', 24],    // IETF protocol assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.88.99.0', 24],  // 6to4 relay
    ['192.168.0.0', 16],  // RFC1918 private
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved / broadcast
  ];
  return blockedRanges.some(([base, len]) => inCidr(ipInt, base, len));
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(trimmed);
  if (version === 4) {
    return isPrivateOrReservedIpv4(trimmed);
  }
  if (version === 6) {
    // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if (trimmed.startsWith('::ffff:')) {
      const mapped = trimmed.slice('::ffff:'.length);
      if (net.isIP(mapped) === 4) {
        return isPrivateOrReservedIpv4(mapped);
      }
      // Handle hex form ::ffff:7f00:1
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIpv4(reconstructed);
        }
      }
      return true;
    }
    if (trimmed === '::' || trimmed === '::1') return true;
    if (trimmed.startsWith('fc') || trimmed.startsWith('fd')) return true; // Unique local fc00::/7
    if (/^fe[89ab]/.test(trimmed)) return true; // Link-local fe80::/10
    if (trimmed.startsWith('ff')) return true; // Multicast ff00::/8
    if (trimmed.startsWith('2001:db8')) return true; // Documentation
    return false;
  }
  return true;
}

export function validatePublicUrl(rawUrl: string): UrlValidationResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { allowed: false, reason: 'Please enter a URL to inspect.' };
  }
  if (trimmed.length > 2048) {
    return { allowed: false, reason: 'URL exceeds maximum allowed length.' };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    // Reject explicit non-http schemes like javascript: or data: without //
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
      return { allowed: false, reason: 'Only public http:// and https:// URLs are allowed.' };
    }
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { allowed: false, reason: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: 'Only public http:// and https:// URLs are allowed.' };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'URLs with embedded credentials are not permitted.' };
  }

  if (!ALLOWED_PORTS.has(parsed.port)) {
    return { allowed: false, reason: 'Only standard web ports (80 and 443) are permitted.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) {
    return { allowed: false, reason: 'Missing hostname in URL.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return { allowed: false, reason: 'Local, internal, and metadata hostnames cannot be fetched.' };
  }

  // Block raw numeric integer or octal IP tricks (e.g. http://2130706433 or http://0x7f000001)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    return { allowed: false, reason: 'Numeric IP encodings are not permitted.' };
  }

  const strippedHost = host.replace(/^\[|\]$/g, '');
  if (net.isIP(strippedHost) !== 0) {
    if (isPrivateOrReservedIp(strippedHost)) {
      return { allowed: false, reason: 'Private, loopback, and reserved IP addresses are blocked.' };
    }
  } else if (!host.includes('.')) {
    return { allowed: false, reason: 'Please provide a fully qualified public domain name.' };
  }

  // Remove fragment before fetching
  parsed.hash = '';

  return {
    allowed: true,
    normalizedUrl: parsed.toString(),
    hostname: host,
  };
}

export function isSafeHttpHref(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}
