const dns = require('dns').promises;
const net = require('net');
const http = require('http');
const https = require('https');

const METADATA_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  '169.254.169.254',
  '100.100.100.200',
  'fd00:ec2::254',
]);

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inIpv4Cidr(ipInt, baseStr, prefixLen) {
  const baseInt = ipv4ToInt(baseStr);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],       // Current network
  ['10.0.0.0', 8],      // Private RFC1918
  ['100.64.0.0', 10],   // Shared / CGNAT RFC6598
  ['127.0.0.0', 8],     // Loopback
  ['169.254.0.0', 16],  // Link-local & cloud metadata
  ['172.16.0.0', 12],   // Private RFC1918
  ['192.0.0.0', 24],    // IETF Protocol Assignments
  ['192.0.2.0', 24],    // TEST-NET-1
  ['192.88.99.0', 24],  // 6to4 Relay Anycast
  ['192.168.0.0', 16],  // Private RFC1918
  ['198.18.0.0', 15],   // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24],  // TEST-NET-3
  ['224.0.0.0', 4],     // Multicast
  ['240.0.0.0', 4],     // Reserved / Broadcast
];

function isBlockedIpv4(ip) {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return true;
  return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(ipInt, base, prefix));
}

function expandIpv6(ip) {
  // Handle zone index if present
  const clean = ip.split('%')[0].toLowerCase();
  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];

  // Handle embedded IPv4 in last group (e.g. ::ffff:127.0.0.1)
  const lastRight = right[right.length - 1];
  const lastLeft = left[left.length - 1];
  const convertTailIpv4 = (arr) => {
    if (arr.length > 0 && arr[arr.length - 1].includes('.')) {
      const v4Int = ipv4ToInt(arr.pop());
      if (v4Int === null) return false;
      arr.push(((v4Int >>> 16) & 0xffff).toString(16));
      arr.push((v4Int & 0xffff).toString(16));
    }
    return true;
  };

  if (!convertTailIpv4(right) || !convertTailIpv4(left)) return null;

  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;

  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  return full.map((g) => parseInt(g, 16));
}

function isBlockedIpv6(ip) {
  const groups = expandIpv6(ip);
  if (!groups || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return true;

  // Unspecified ::
  if (groups.every((g) => g === 0)) return true;
  // Loopback ::1
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  const isV4Compat = groups.slice(0, 6).every((g) => g === 0);
  if (isV4Mapped || isV4Compat) {
    const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  // Discard prefix 100::/64
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
  // Benchmarking / Docs 2001:db8::/32
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;
  // Unique Local fc00::/7
  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  // Multicast ff00::/8
  if ((groups[0] & 0xff00) === 0xff00) return true;
  // AWS EC2 IPv6 metadata fd00:ec2::254 is already covered by fc00::/7

  return false;
}

function isBlockedIp(ip) {
  const cleanIp = String(ip || '').replace(/^\[|\]$/g, '').split('%')[0];
  const ver = net.isIP(cleanIp);
  if (ver === 4) return isBlockedIpv4(cleanIp);
  if (ver === 6) return isBlockedIpv6(cleanIp);
  return true;
}

function isCloudMetadataIp(ip) {
  const cleanIp = String(ip || '').replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  return cleanIp === '169.254.169.254' || cleanIp === '100.100.100.200' || cleanIp === 'fd00:ec2::254';
}

function isPrivateOrLocalHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    METADATA_HOSTNAMES.has(h)
  ) {
    return true;
  }
  return false;
}

/**
 * Parse and validate URL syntax, protocol, and port before any DNS or network I/O.
 */
function parseAndValidateUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error('A valid HTTP/HTTPS URL (under 2048 characters) is required');
  }
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error('URL contains invalid whitespace or control characters');
  }

  // Reject explicit non-HTTP(S) schemes before auto-prefixing https://
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  const inlineScheme = !schemeMatch && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^localhost:\d+/i.test(trimmed);
  if (schemeMatch && !['http', 'https'].includes(schemeMatch[1].toLowerCase())) {
    throw new Error(`Unsupported protocol "${schemeMatch[1]}". Only HTTP and HTTPS are allowed.`);
  }
  if (inlineScheme) {
    const proto = trimmed.split(':')[0];
    if (!['http', 'https'].includes(proto.toLowerCase())) {
      throw new Error(`Unsupported protocol "${proto}". Only HTTP and HTTPS are allowed.`);
    }
  }

  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsedUrl;
  try {
    parsedUrl = new URL(normalized);
  } catch (_) {
    throw new Error('Invalid URL format');
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsedUrl.protocol}". Only HTTP and HTTPS are allowed.`);
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error('URLs with embedded credentials are not allowed');
  }
  if (!parsedUrl.hostname) {
    throw new Error('URL must contain a valid hostname');
  }

  const port = parsedUrl.port ? Number(parsedUrl.port) : (parsedUrl.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid port number');
  }

  return { parsedUrl, port };
}

/**
 * Validate URL and resolve DNS to prevent SSRF, private IP access, metadata access, and DNS rebinding.
 */
async function validateTarget(rawUrl, options = {}) {
  const {
    allowPrivate = process.env.ALLOW_LOCAL_SCAN === 'true',
    lookupFn = (hostname) => dns.lookup(hostname, { all: true }),
  } = options;

  const { parsedUrl, port } = parseAndValidateUrl(rawUrl);
  const rawHost = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  const lowerHost = rawHost.toLowerCase().replace(/\.$/, '');

  // Always block cloud metadata endpoints, even in local dev mode
  if (METADATA_HOSTNAMES.has(lowerHost) || isCloudMetadataIp(lowerHost)) {
    throw new Error(`Access to cloud metadata endpoint "${rawHost}" is blocked`);
  }

  if (!allowPrivate && isPrivateOrLocalHostname(lowerHost)) {
    throw new Error(`Access to local or internal hostname "${rawHost}" is blocked`);
  }

  let records;
  if (net.isIP(rawHost)) {
    records = [{ address: rawHost, family: net.isIP(rawHost) }];
  } else {
    try {
      records = await lookupFn(rawHost);
    } catch (err) {
      throw new Error(`DNS resolution failed for "${rawHost}": ${err.message}`);
    }
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`No DNS records found for "${rawHost}"`);
  }

  let anyPrivate = false;
  for (const rec of records) {
    const addr = rec.address;
    if (isCloudMetadataIp(addr)) {
      throw new Error(`Target resolves to blocked cloud metadata IP (${addr})`);
    }
    if (isBlockedIp(addr)) {
      anyPrivate = true;
      if (!allowPrivate) {
        throw new Error(`Target resolves to blocked private or reserved IP (${addr})`);
      }
    }
  }

  const primary = records[0];
  return {
    url: parsedUrl.href,
    parsedUrl,
    hostname: rawHost,
    port,
    protocol: parsedUrl.protocol,
    resolvedIp: primary.address,
    family: primary.family || net.isIP(primary.address),
    isPrivateTarget: anyPrivate || isPrivateOrLocalHostname(lowerHost),
  };
}

function singleHttpRequest(validated, options = {}) {
  const {
    method = 'GET',
    timeoutMs = 10000,
    maxBytes = 512 * 1024,
    allowPrivate = false,
    allowInsecureTls = false,
    signal,
  } = options;

  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      return reject(Object.assign(new Error('Request aborted'), { name: 'AbortError' }));
    }

    const isHttps = validated.protocol === 'https:';
    const transport = isHttps ? https : http;
    const defaultPort = isHttps ? 443 : 80;
    const hostHeader = validated.port === defaultPort
      ? validated.hostname
      : `${validated.hostname}:${validated.port}`;

    const reqOptions = {
      host: validated.resolvedIp,
      port: validated.port,
      method,
      path: `${validated.parsedUrl.pathname}${validated.parsedUrl.search}`,
      headers: {
        Host: hostHeader,
        'User-Agent': 'SecurePage-Analyzer/2.0',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Encoding': 'identity',
        Connection: 'close',
      },
      timeout: timeoutMs,
    };

    if (isHttps) {
      reqOptions.servername = net.isIP(validated.hostname) ? undefined : validated.hostname;
      // Only allow insecure TLS when explicitly permitted for local targets
      reqOptions.rejectUnauthorized = !(allowInsecureTls && validated.isPrivateTarget);
    }

    let settled = false;
    const finish = (err, resObj) => {
      if (settled) return;
      settled = true;
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(resObj);
    };

    const req = transport.request(reqOptions, (res) => {
      const chunks = [];
      let totalBytes = 0;
      let truncated = false;

      if (method === 'HEAD') {
        res.resume();
        res.on('end', () => {
          finish(null, {
            statusCode: res.statusCode,
            headers: res.headers,
            body: '',
            truncated: false,
          });
        });
        return;
      }

      res.on('data', (chunk) => {
        if (totalBytes + chunk.length <= maxBytes) {
          chunks.push(chunk);
          totalBytes += chunk.length;
        } else {
          const remaining = maxBytes - totalBytes;
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
            totalBytes += remaining;
          }
          truncated = true;
          res.destroy();
        }
      });

      res.on('end', () => {
        finish(null, {
          statusCode: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
        });
      });

      res.on('close', () => {
        if (truncated) {
          finish(null, {
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated: true,
          });
        }
      });

      res.on('error', (err) => finish(err));
    });

    req.on('socket', (socket) => {
      socket.on('connect', () => {
        const remote = socket.remoteAddress;
        if (remote) {
          if (isCloudMetadataIp(remote) || (!allowPrivate && isBlockedIp(remote))) {
            req.destroy(new Error(`Blocked destination IP detected at socket layer (${remote})`));
          }
        }
      });
    });

    const onAbort = () => {
      req.destroy(Object.assign(new Error('Request aborted'), { name: 'AbortError' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    req.on('timeout', () => {
      req.destroy(new Error(`HTTP request timed out after ${timeoutMs / 1000}s`));
    });
    req.on('error', (err) => finish(err));
    req.end();
  });
}

/**
 * Fetch target URL with redirect re-validation, IP pinning (anti-DNS-rebinding), timeout, and byte limits.
 */
async function safeFetchWithRedirects(rawUrl, options = {}) {
  const {
    method = 'GET',
    maxRedirects = 5,
    timeoutMs = 10000,
    maxBytes = 512 * 1024,
    allowPrivate = process.env.ALLOW_LOCAL_SCAN === 'true',
    allowInsecureTls = false,
    lookupFn,
    signal,
  } = options;

  let currentUrl = rawUrl;
  const redirectChain = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validateTarget(currentUrl, { allowPrivate, lookupFn });
    const response = await singleHttpRequest(validated, {
      method,
      timeoutMs,
      maxBytes,
      allowPrivate,
      allowInsecureTls,
      signal,
    });

    const status = response.statusCode || 0;
    const isRedirect = [301, 302, 303, 307, 308].includes(status);

    if (isRedirect && response.headers.location) {
      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirect limit (${maxRedirects})`);
      }
      const nextUrl = new URL(response.headers.location, validated.url).href;
      redirectChain.push({ url: validated.url, statusCode: status, location: nextUrl });
      currentUrl = nextUrl;
      continue;
    }

    return {
      finalTarget: validated,
      statusCode: status,
      headers: response.headers,
      body: response.body,
      truncated: response.truncated,
      redirectChain,
    };
  }

  throw new Error(`Exceeded maximum redirect limit (${maxRedirects})`);
}

module.exports = {
  parseAndValidateUrl,
  validateTarget,
  safeFetchWithRedirects,
  isBlockedIp,
  isBlockedIpv4,
  isBlockedIpv6,
  isPrivateOrLocalHostname,
  isCloudMetadataIp,
};
