import dns from 'node:dns/promises';
import net from 'node:net';
import { NextRequest, NextResponse } from 'next/server';
import { auditResponseHeaders } from '@/lib/analyzer';
import type { EndpointCheckResult, ResponseHeadersMap } from '@/lib/types';
import { isPrivateOrReservedIp, validatePublicUrl } from '@/lib/urlGuard';

export const runtime = 'nodejs';

const FETCH_TIMEOUT_MS = 7000;

async function assertHostnamePublic(hostname: string): Promise<void> {
  const stripped = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(stripped) !== 0) {
    if (isPrivateOrReservedIp(stripped)) {
      throw new Error('Target resolves to a private or reserved IP address.');
    }
    return;
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error('Could not resolve target hostname.');
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('Target resolves to a private, loopback, or reserved IP address.');
    }
  }
}

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON request body.' }, { status: 400 });
  }

  const rawUrl =
    body && typeof body === 'object' && 'url' in body && typeof (body as { url: unknown }).url === 'string'
      ? (body as { url: string }).url
      : '';
  const requestedMethod =
    body && typeof body === 'object' && 'method' in body && (body as { method: unknown }).method === 'OPTIONS'
      ? 'OPTIONS'
      : 'GET';

  const check = validatePublicUrl(rawUrl);
  if (!check.allowed || !check.normalizedUrl || !check.hostname) {
    return NextResponse.json(
      { error: check.reason || 'Please provide a valid public http(s) URL.' },
      { status: 400 }
    );
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    await assertHostnamePublic(check.hostname);
    const start = Date.now();
    const res = await fetch(check.normalizedUrl, {
      method: requestedMethod,
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'LensAudit-Safe-Header-Check/1.0',
        Accept: 'application/json,text/html;q=0.8,*/*;q=0.1',
      },
      cache: 'no-store',
    });
    const elapsedMs = Date.now() - start;

    // Immediately cancel response body — we inspect headers & status strictly (zero exfiltration)
    if (res.body) {
      try {
        await res.body.cancel();
      } catch {
        // Ignore cancel errors
      }
    }

    const headers: ResponseHeadersMap = {};
    res.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    const headerAudit = auditResponseHeaders(headers);
    const notes: string[] = [];
    if (res.status === 401 || res.status === 403) {
      notes.push('Endpoint enforces authentication or authorization for unauthenticated requests (expected for private APIs).');
    } else if (res.status >= 200 && res.status < 300) {
      notes.push('Endpoint responded with 2xx to an unauthenticated read-only request — verify it only exposes intentionally public data.');
    } else if (res.status >= 300 && res.status < 400) {
      notes.push('Endpoint returned a redirect response. Redirects are not automatically followed during header checks.');
    }

    const allowHeader = headers['allow'] ?? null;
    if (allowHeader && /\b(PUT|DELETE|TRACE)\b/i.test(allowHeader)) {
      notes.push(`Allow header advertises state-changing/diagnostic methods (${allowHeader}). Verify strict authz and disable TRACE.`);
    }
    const corsOrigin = headers['access-control-allow-origin'] ?? null;
    const corsCreds = headers['access-control-allow-credentials'] ?? null;
    if (corsOrigin === '*' && corsCreds?.toLowerCase() === 'true') {
      notes.push('High-risk CORS combination: wildcard Access-Control-Allow-Origin with credentials enabled.');
    }

    const result: EndpointCheckResult = {
      url: check.normalizedUrl,
      method: requestedMethod,
      status: res.status,
      statusText: res.statusText || '',
      elapsedMs,
      contentType: headers['content-type'] || 'unknown',
      allowHeader,
      corsOrigin,
      corsCredentials: corsCreds,
      cacheControl: headers['cache-control'] || null,
      headerAudit,
      notes,
      checkedAt: new Date().toISOString(),
    };

    return NextResponse.json({ result });
  } catch (err) {
    const message =
      err instanceof Error && err.name === 'AbortError'
        ? 'Endpoint check timed out.'
        : err instanceof Error
          ? err.message
          : 'Unable to check target endpoint.';
    return NextResponse.json({ error: message }, { status: 422 });
  } finally {
    clearTimeout(timer);
  }
}
