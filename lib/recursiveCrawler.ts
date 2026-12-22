import type { AssetKind, EndpointCategoryGroup, EndpointEntry } from './types';

export interface DiscoveredAssetRef {
  url: string;
  priority: number; // lower = fetch first
  reason: string;
  ext: string;
}

const CRAWLABLE_EXT_RE =
  /\.(js|mjs|cjs|jsx|ts|tsx|css|scss|less|json|xml|svg|yaml|yml|env|map|graphql|gql|toml|ini|conf|config|properties|sol|vy|txt)(\?[^"'`\s<>]*)?$/i;

const PRIORITY_EXT: Record<string, number> = {
  js: 1,
  mjs: 1,
  cjs: 1,
  ts: 1,
  tsx: 1,
  jsx: 1,
  map: 2,
  env: 2,
  json: 2,
  graphql: 2,
  gql: 2,
  sol: 2,
  yaml: 3,
  yml: 3,
  toml: 3,
  xml: 3,
  conf: 3,
  config: 3,
  css: 4,
  scss: 4,
  less: 4,
  svg: 5,
  txt: 5,
};

function isNoiseAssetUrl(urlObj: URL): boolean {
  const path = urlObj.pathname.toLowerCase();
  // Skip binary fonts/media/images except SVG (which can contain XSS/URLs)
  if (/\.(png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|zip|gz|tar)$/i.test(path)) {
    return true;
  }
  return false;
}

function addCandidate(
  rawRef: string,
  baseUrl: string,
  reason: string,
  sameOriginOnly: boolean,
  seen: Set<string>,
  out: DiscoveredAssetRef[],
  allowImplicitJs = false
) {
  let cleaned = rawRef.trim().replace(/\\u002F/gi, '/').replace(/\\\//g, '/');
  if (
    !cleaned ||
    cleaned.startsWith('data:') ||
    cleaned.startsWith('blob:') ||
    cleaned.startsWith('javascript:') ||
    cleaned.startsWith('mailto:') ||
    cleaned.startsWith('#') ||
    cleaned.includes('${') ||
    cleaned.length > 400
  ) {
    return;
  }

  // Strip trailing punctuation often captured inside JS/CSS strings
  cleaned = cleaned.replace(/[),;'"`]+$/, '');

  // If allowImplicitJs and relative module specifier without extension (e.g., "./utils/auth"), try keeping as-is only if it looks like a file path with extension
  if (!CRAWLABLE_EXT_RE.test(cleaned)) {
    if (!allowImplicitJs) return;
    if (!/^(?:\.\/|\.\.\/|\/)[^\s]+$/.test(cleaned)) return;
    if (/\/$/.test(cleaned)) return;
    // Only append .js if it doesn't look like an API route
    if (/^\/(?:api|graphql|gql|auth|admin|v[1-4]|login|logout|users|orders)\b/i.test(cleaned)) return;
    cleaned = `${cleaned}.js`;
  }

  let resolved: URL;
  try {
    resolved = new URL(cleaned, baseUrl);
  } catch {
    return;
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
  if (isNoiseAssetUrl(resolved)) return;

  const baseOrigin = new URL(baseUrl).origin;
  if (sameOriginOnly && resolved.origin !== baseOrigin) return;

  // Strip fragment so /app.js#foo and /app.js deduplicate cleanly
  resolved.hash = '';
  const normalized = resolved.toString();
  if (seen.has(normalized)) return;
  seen.add(normalized);

  const extMatch = resolved.pathname.match(/\.([a-z0-9]+)$/i);
  const ext = extMatch ? extMatch[1].toLowerCase() : 'js';
  out.push({
    url: normalized,
    priority: PRIORITY_EXT[ext] ?? 6,
    reason,
    ext,
  });
}

/**
 * Recursively discover referenced static/script/config files inside HTML, JS/TS,
 * CSS, JSON, XML, or Source Maps (never sends requests — pure URL extraction).
 */
export function extractReferencedAssetUrls(
  content: string,
  baseUrl: string,
  kind: AssetKind,
  options?: { sameOriginOnly?: boolean; includeSourceMaps?: boolean; maxRefs?: number }
): DiscoveredAssetRef[] {
  const sameOriginOnly = options?.sameOriginOnly ?? true;
  const includeSourceMaps = options?.includeSourceMaps ?? false;
  const maxRefs = options?.maxRefs ?? 120;

  const out: DiscoveredAssetRef[] = [];
  const seen = new Set<string>();

  const push = (raw: string, reason: string, allowImplicitJs = false) => {
    if (out.length >= maxRefs) return;
    addCandidate(raw, baseUrl, reason, sameOriginOnly, seen, out, allowImplicitJs);
  };

  if (kind === 'html' || kind === 'xml') {
    const tagRe =
      /<(?:script|link|iframe|embed|object|source)\b[^>]*\b(?:src|href|data)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
    let m: RegExpExecArray | null;
    while ((m = tagRe.exec(content)) !== null && out.length < maxRefs) {
      push(m[1] || m[2] || m[3] || '', 'html-tag');
    }

    // Inline <script> blocks or JSON blobs inside HTML (e.g., __NEXT_DATA__, Vite manifest)
    const inlineAssetRe =
      /["'`](\/(?:_next\/static|static|assets|js|scripts|chunks|dist|build)\/[A-Za-z0-9_./-]+\.(?:js|mjs|cjs|ts|tsx|css|json|xml|yaml|yml|map|env)(?:\?[^"'`\s<>]*)?)["'`]/gi;
    while ((m = inlineAssetRe.exec(content)) !== null && out.length < maxRefs) {
      const ref = m[1];
      if (/\.map(\?|$)/i.test(ref) && !includeSourceMaps) continue;
      push(ref, 'html-inline-ref');
    }
  }

  if (kind === 'javascript' || kind === 'html' || kind === 'json') {
    // 1. Static/dynamic ES imports, CommonJS require(), Web Worker importScripts()
    const importRe =
      /(?:\bimport\s*\(\s*|\bimport\s+(?:[\s\w*{},]+from\s+)?|\bexport\s+[\s\w*{},]+from\s+|\brequire\s*\(\s*|\bimportScripts\s*\(\s*)["'`]([^"'`\n]{1,300})["'`]/g;
    let m: RegExpExecArray | null;
    while ((m = importRe.exec(content)) !== null && out.length < maxRefs) {
      push(m[1], 'js-import', true);
    }

    // 2. Next.js / Webpack / Vite / Rollup chunk paths & quoted asset URLs
    const chunkPathRe =
      /["'`]((?:\.\/|\.\.\/|\/|https?:\/\/)[A-Za-z0-9_./:@%-]+\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|json|xml|yaml|yml|env|graphql|gql|toml|sol|map)(?:\?[^"'`\s<>]{0,120})?)["'`]/gi;
    while ((m = chunkPathRe.exec(content)) !== null && out.length < maxRefs) {
      const ref = m[1];
      if (/\.map(\?|$)/i.test(ref) && !includeSourceMaps) continue;
      push(ref, 'js-chunk-or-asset-ref');
    }

    // 3. Webpack runtime chunk concatenation patterns like: "static/chunks/" + e + ".js" or quoted partial chunk filenames
    const nextChunkRe = /((?:static\/chunks|assets|chunks|_next\/static\/chunks)\/[A-Za-z0-9_./-]+\.(?:js|mjs|css|json))/gi;
    while ((m = nextChunkRe.exec(content)) !== null && out.length < maxRefs) {
      const raw = m[1].startsWith('/') ? m[1] : `/${m[1]}`;
      push(raw, 'bundler-chunk-manifest');
    }

    // 4. Explicit sourceMappingURL references
    if (includeSourceMaps) {
      const smRe = /[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g;
      while ((m = smRe.exec(content)) !== null && out.length < maxRefs) {
        push(m[1], 'sourcemap-ref');
      }
    }
  }

  if (kind === 'css' || kind === 'html') {
    const cssImportRe = /@import\s+(?:url\(\s*)?["']?([^"')]+)["']?\s*\)?/gi;
    let m: RegExpExecArray | null;
    while ((m = cssImportRe.exec(content)) !== null && out.length < maxRefs) {
      push(m[1], 'css-import');
    }
    const cssUrlRe = /url\(\s*["']?([^"')]+)["']?\s*\)/gi;
    while ((m = cssUrlRe.exec(content)) !== null && out.length < maxRefs) {
      push(m[1], 'css-url');
    }
  }

  if (kind === 'xml') {
    const locRe = /<loc>\s*(https?:\/\/[^<\s]+)\s*<\/loc>/gi;
    let m: RegExpExecArray | null;
    while ((m = locRe.exec(content)) !== null && out.length < maxRefs) {
      push(m[1], 'xml-sitemap');
    }
  }

  out.sort((a, b) => a.priority - b.priority);
  return out;
}

/**
 * Smart noise-reduction endpoint categorization (inspired by js-recon-scanner).
 */
export function categorizeEndpointGroup(
  value: string,
  kind: EndpointEntry['kind']
): EndpointCategoryGroup {
  const lower = value.toLowerCase();
  if (kind === 'auth-route' || kind === 'admin-or-internal' || kind === 'file-or-backup-ref') {
    return 'auth-admin';
  }
  if (
    /google-analytics|googletagmanager|doubleclick|segment\.io|segment\.com|mixpanel|amplitude|hotjar|posthog|plausible|clarity\.ms|facebook\.com\/tr|pixel|sentry\.io|datadoghq|intercom|hubspot|fullstory|matomo|beacon/.test(
      lower
    )
  ) {
    return 'analytics-tracking';
  }
  if (
    /fonts\.googleapis|fonts\.gstatic|youtube\.com|youtu\.be|vimeo\.com|wistia|gravatar\.com|unsplash\.com|pexels\.com|\.(png|jpe?g|gif|webp|avif|svg|woff2?|ttf|mp4|webm|mp3)(\?|$)/.test(
      lower
    )
  ) {
    return 'media-embed';
  }
  if (
    kind === 'rest-api' ||
    kind === 'graphql' ||
    kind === 'websocket' ||
    kind === 'rpc-endpoint'
  ) {
    return 'app-endpoint';
  }
  return 'third-party-api';
}
