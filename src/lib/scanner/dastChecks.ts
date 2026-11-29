import crypto from 'node:crypto';
import tls from 'node:tls';
import * as cheerio from 'cheerio';
import type { DastSummary } from '../../types/audit';

export interface SafeFetchLikeResult {
  ok: boolean;
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  error?: string;
}

export type SafeFetcherFn = (
  url: string,
  options?: {
    timeoutMs?: number;
    maxBytes?: number;
    maxRedirects?: number;
    method?: 'GET' | 'HEAD' | 'POST';
    allowJavaScript?: boolean;
    extraHeaders?: Record<string, string>;
    bodyText?: string;
  }
) => Promise<SafeFetchLikeResult>;

export interface HtmlCodeInspectionResult {
  suspiciousComments: string[];
  suspiciousHiddenInputs: Array<{ name: string; preview: string }>;
  sameOriginScriptUrls: string[];
  discoveredApiEndpoints: string[];
}

export interface JsBundleFinding {
  scriptUrl: string;
  hasSourceMap: boolean;
  sourceMapUrl?: string;
  redactedSecrets: Array<{ type: string; maskedPreview: string }>;
  discoveredApiEndpoints: string[];
}

export interface Soft404Fingerprint {
  statusCode: number;
  bodyHash: string;
  bodyLength: number;
  isHtml: boolean;
}

export interface SensitivePathExposure {
  path: string;
  statusCode: number;
  snippet: string;
}

export const CORS_PROBE_ORIGIN = 'https://originsec-cors-probe.example';

const SUSPICIOUS_COMMENT_RE = /\b(todo|fixme|hack|bug|admin|debug|password|passwd|secret|token|api[_-]?key|bypass|internal)\b/i;
const SENSITIVE_INPUT_NAME_RE = /(secret|token|api[_-]?key|apikey|password|passwd|admin|auth|role|debug|private)/i;
const BENIGN_CSRF_INPUT_RE = /^(csrf|_csrf|csrf_token|authenticity_token|__requestverificationtoken|__viewstate|__eventvalidation|xsrf)$/i;

const API_ROUTE_RE = /['"`](\/(?:api|v1|v2|v3|graphql)(?:\/[a-zA-Z0-9_.:-]+){0,6})['"`]/g;

const SECRET_PATTERNS: Array<{ type: string; regex: RegExp }> = [
  { type: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { type: 'Stripe Live Secret Key', regex: /\b(sk_live_[0-9a-zA-Z]{16,})\b/g },
  { type: 'GitHub Token', regex: /\b(gh[pousr]_[0-9a-zA-Z]{30,})\b/g },
  { type: 'Slack Token', regex: /\b(xox[baprs]-[0-9a-zA-Z-]{10,})\b/g },
  { type: 'SendGrid API Key', regex: /\b(SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,})\b/g },
  { type: 'Private Key Block', regex: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g },
];

export function redactSecretMatch(raw: string): string {
  const clean = raw.trim();
  if (!clean) return '[REDACTED]';
  if (clean.startsWith('-----BEGIN')) {
    return `${clean.slice(0, 32)} [REDACTED]`;
  }
  if (clean.length <= 10) {
    return `${clean.slice(0, 2)}****`;
  }
  return `${clean.slice(0, 5)}****${clean.slice(-4)}`;
}

export function redactEnvSnippet(rawBody: string, maxLen = 140): string {
  const lines = rawBody
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
    .slice(0, 3);
  const masked = lines.map((line) => {
    const eq = line.indexOf('=');
    if (eq > 0) {
      return `${line.slice(0, eq)}=[REDACTED]`;
    }
    return line.slice(0, 48);
  });
  return masked.join('; ').slice(0, maxLen) || '[REDACTED_CONTENT]';
}

export function inspectHtmlCodeSignals(html: string, finalUrl: string): HtmlCodeInspectionResult {
  if (!html) {
    return {
      suspiciousComments: [],
      suspiciousHiddenInputs: [],
      sameOriginScriptUrls: [],
      discoveredApiEndpoints: [],
    };
  }

  let baseOrigin = '';
  try {
    baseOrigin = new URL(finalUrl).origin;
  } catch {
    baseOrigin = '';
  }

  const suspiciousComments: string[] = [];
  const commentMatches = html.match(/<!--([\s\S]*?)-->/g) || [];
  for (const rawComment of commentMatches) {
    const inner = rawComment.slice(4, -3).replace(/\s+/g, ' ').trim();
    if (!inner || inner.length > 500) continue;
    if (SUSPICIOUS_COMMENT_RE.test(inner)) {
      suspiciousComments.push(inner.slice(0, 140));
      if (suspiciousComments.length >= 10) break;
    }
  }

  const $ = cheerio.load(html);
  const suspiciousHiddenInputs: Array<{ name: string; preview: string }> = [];
  $('input[type="hidden"]').each((_, el) => {
    const name = ($(el).attr('name') || $(el).attr('id') || '').trim();
    const val = ($(el).attr('value') || '').trim();
    if (!name || !val) return;
    if (BENIGN_CSRF_INPUT_RE.test(name)) return;
    if (SENSITIVE_INPUT_NAME_RE.test(name)) {
      suspiciousHiddenInputs.push({
        name: name.slice(0, 60),
        preview: redactSecretMatch(val),
      });
    }
  });

  const scriptSet = new Set<string>();
  $('script[src]').each((_, el) => {
    const src = $(el).attr('src')?.trim();
    if (!src || !baseOrigin) return;
    try {
      const resolved = new URL(src, finalUrl);
      if (resolved.origin === baseOrigin && (resolved.protocol === 'https:' || resolved.protocol === 'http:')) {
        scriptSet.add(resolved.toString());
      }
    } catch {
      // Ignore invalid script src
    }
  });

  const apiSet = new Set<string>();
  $('script:not([src])').each((_, el) => {
    const txt = $(el).text() || '';
    let m: RegExpExecArray | null;
    API_ROUTE_RE.lastIndex = 0;
    while ((m = API_ROUTE_RE.exec(txt)) !== null) {
      if (m[1]) apiSet.add(m[1]);
      if (apiSet.size >= 25) break;
    }
  });

  $('[action], [data-endpoint], [data-api]').each((_, el) => {
    const attrVal = $(el).attr('action') || $(el).attr('data-endpoint') || $(el).attr('data-api') || '';
    if (/^\/(?:api|v1|v2|v3|graphql)\b/i.test(attrVal.trim())) {
      apiSet.add(attrVal.trim().split('?')[0]);
    }
  });

  return {
    suspiciousComments: Array.from(new Set(suspiciousComments)).sort(),
    suspiciousHiddenInputs: suspiciousHiddenInputs.slice(0, 8),
    sameOriginScriptUrls: Array.from(scriptSet).sort().slice(0, 6),
    discoveredApiEndpoints: Array.from(apiSet).sort().slice(0, 25),
  };
}

export function inspectJsBundleText(jsText: string, scriptUrl: string): JsBundleFinding {
  const sourceMapMatch = jsText.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/);
  const redactedSecrets: Array<{ type: string; maskedPreview: string }> = [];
  const seenSecret = new Set<string>();

  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pat.regex.exec(jsText)) !== null) {
      const token = m[1] || m[0];
      const preview = redactSecretMatch(token);
      const key = `${pat.type}:${preview}`;
      if (!seenSecret.has(key)) {
        seenSecret.add(key);
        redactedSecrets.push({ type: pat.type, maskedPreview: preview });
      }
      if (redactedSecrets.length >= 10) break;
    }
  }

  const apiSet = new Set<string>();
  API_ROUTE_RE.lastIndex = 0;
  let apiMatch: RegExpExecArray | null;
  while ((apiMatch = API_ROUTE_RE.exec(jsText)) !== null) {
    if (apiMatch[1]) apiSet.add(apiMatch[1]);
    if (apiSet.size >= 25) break;
  }

  return {
    scriptUrl,
    hasSourceMap: Boolean(sourceMapMatch),
    sourceMapUrl: sourceMapMatch ? sourceMapMatch[1].slice(0, 140) : undefined,
    redactedSecrets,
    discoveredApiEndpoints: Array.from(apiSet).sort(),
  };
}

export async function scanJsBundlesForSecretsAndApis(
  scriptUrls: string[],
  fetcher: SafeFetcherFn,
  timeoutMs: number
): Promise<{
  bundlesInspected: number;
  sourceMapsExposed: string[];
  redactedSecrets: Array<{ scriptUrl: string; type: string; maskedPreview: string }>;
  discoveredApiEndpoints: string[];
}> {
  const targets = scriptUrls.slice(0, 6);
  if (targets.length === 0) {
    return {
      bundlesInspected: 0,
      sourceMapsExposed: [],
      redactedSecrets: [],
      discoveredApiEndpoints: [],
    };
  }

  const results = await Promise.all(
    targets.map(async (url) => {
      const res = await fetcher(url, {
        timeoutMs,
        maxBytes: 256 * 1024,
        allowJavaScript: true,
      }).catch(() => null);
      if (!res || !res.ok || res.statusCode >= 400 || !res.body) {
        return null;
      }
      return inspectJsBundleText(res.body, url);
    })
  );

  let bundlesInspected = 0;
  const sourceMapsExposed: string[] = [];
  const redactedSecrets: Array<{ scriptUrl: string; type: string; maskedPreview: string }> = [];
  const apiSet = new Set<string>();

  for (const item of results) {
    if (!item) continue;
    bundlesInspected++;
    if (item.hasSourceMap) {
      sourceMapsExposed.push(`${item.scriptUrl}${item.sourceMapUrl ? ` (${item.sourceMapUrl})` : ''}`);
    }
    for (const sec of item.redactedSecrets) {
      redactedSecrets.push({ scriptUrl: item.scriptUrl, ...sec });
    }
    for (const ep of item.discoveredApiEndpoints) {
      apiSet.add(ep);
    }
  }

  return {
    bundlesInspected,
    sourceMapsExposed: sourceMapsExposed.sort(),
    redactedSecrets,
    discoveredApiEndpoints: Array.from(apiSet).sort().slice(0, 30),
  };
}

export function createSoft404Fingerprint(statusCode: number, body: string, contentType = ''): Soft404Fingerprint {
  const normalized = body.trim();
  const bodyHash = crypto.createHash('sha256').update(normalized).digest('hex');
  return {
    statusCode,
    bodyHash,
    bodyLength: normalized.length,
    isHtml: /text\/html|application\/xhtml/i.test(contentType) || /<!doctype html|<html/i.test(normalized.slice(0, 300)),
  };
}

export function isSoft404Response(
  res: { statusCode: number; body: string; headers: Record<string, string> },
  fp: Soft404Fingerprint | null
): boolean {
  if (res.statusCode !== 200) return true;
  const trimmed = res.body.trim();
  if (!trimmed) return true;
  if (fp && fp.statusCode === 200) {
    const hash = crypto.createHash('sha256').update(trimmed).digest('hex');
    if (hash === fp.bodyHash) return true;
    const isHtml = /<!doctype html|<html/i.test(trimmed.slice(0, 300));
    if (fp.isHtml && isHtml && Math.abs(trimmed.length - fp.bodyLength) < 120) {
      return true;
    }
  }
  return false;
}

export function validateSensitivePathContent(
  pathStr: string,
  body: string,
  contentType = ''
): { valid: boolean; snippet: string } {
  const trimmed = body.trim();
  const looksLikeHtml = /<!doctype html|<html/i.test(trimmed.slice(0, 400)) || /text\/html/i.test(contentType);

  switch (pathStr) {
    case '/.env':
    case '/.env.local':
      if (!looksLikeHtml && /^[A-Z0-9_]{2,45}=/m.test(trimmed)) {
        return { valid: true, snippet: redactEnvSnippet(trimmed) };
      }
      return { valid: false, snippet: '' };
    case '/.git/HEAD':
      if (/^(ref:\s*refs\/|[0-9a-f]{40}\b)/i.test(trimmed)) {
        return { valid: true, snippet: trimmed.slice(0, 80) };
      }
      return { valid: false, snippet: '' };
    case '/.git/config':
      if (!looksLikeHtml && (/\[core\]/i.test(trimmed) || /\[remote\s+"/i.test(trimmed))) {
        return { valid: true, snippet: '[core] git repository config exposed' };
      }
      return { valid: false, snippet: '' };
    case '/config.json':
      if (!looksLikeHtml && trimmed.startsWith('{') && /"(?:apiKey|secret|database|db|password|host|token|env)"/i.test(trimmed)) {
        return { valid: true, snippet: 'JSON config object with sensitive keys' };
      }
      return { valid: false, snippet: '' };
    case '/wp-config.php':
      if (/DB_NAME|DB_USER|DB_PASSWORD|AUTH_KEY/i.test(trimmed)) {
        return { valid: true, snippet: 'WordPress wp-config constants exposed' };
      }
      return { valid: false, snippet: '' };
    case '/backup.sql':
    case '/dump.sql':
      if (!looksLikeHtml && /(CREATE TABLE|INSERT INTO|mysqldump|PostgreSQL database dump)/i.test(trimmed)) {
        return { valid: true, snippet: 'SQL dump header detected' };
      }
      return { valid: false, snippet: '' };
    case '/swagger.json':
    case '/openapi.json':
    case '/v2/api-docs':
      if (!looksLikeHtml && trimmed.startsWith('{') && /"(?:openapi|swagger|paths)"/i.test(trimmed)) {
        return { valid: true, snippet: 'OpenAPI/Swagger specification publicly accessible' };
      }
      return { valid: false, snippet: '' };
    case '/server-status':
      if (/Apache Server Status|Server Version:|Total accesses:/i.test(trimmed)) {
        return { valid: true, snippet: 'Apache /server-status diagnostics exposed' };
      }
      return { valid: false, snippet: '' };
    case '/.DS_Store':
      if (!looksLikeHtml && trimmed.includes('Bud1')) {
        return { valid: true, snippet: 'macOS .DS_Store directory index file exposed' };
      }
      return { valid: false, snippet: '' };
    default:
      return { valid: false, snippet: '' };
  }
}

export const SENSITIVE_PATHS_TO_PROBE = [
  '/.env',
  '/.env.local',
  '/.git/HEAD',
  '/.git/config',
  '/config.json',
  '/wp-config.php',
  '/backup.sql',
  '/dump.sql',
  '/swagger.json',
  '/openapi.json',
  '/v2/api-docs',
  '/server-status',
  '/.DS_Store',
] as const;

export async function probeSensitivePathsWithSoft404(
  origin: string,
  fetcher: SafeFetcherFn,
  timeoutMs: number
): Promise<{
  checkedCount: number;
  soft404Filtered: boolean;
  exposed: SensitivePathExposure[];
}> {
  const softRes = await fetcher(`${origin}/__originsec_soft404_probe_8f3a9c__`, {
    timeoutMs,
    maxBytes: 16384,
  }).catch(() => null);

  const softFp =
    softRes && softRes.statusCode > 0
      ? createSoft404Fingerprint(softRes.statusCode, softRes.body, softRes.headers['content-type'] || '')
      : null;

  const exposed: SensitivePathExposure[] = [];
  const paths = [...SENSITIVE_PATHS_TO_PROBE];

  for (let i = 0; i < paths.length; i += 5) {
    const batch = paths.slice(i, i + 5);
    const batchResults = await Promise.all(
      batch.map(async (p) => {
        const res = await fetcher(`${origin}${p}`, { timeoutMs, maxBytes: 16384 }).catch(() => null);
        return { path: p, res };
      })
    );

    for (const { path: p, res } of batchResults) {
      if (!res || !res.ok || res.statusCode !== 200) continue;
      if (isSoft404Response(res, softFp)) continue;
      const check = validateSensitivePathContent(p, res.body, res.headers['content-type'] || '');
      if (check.valid) {
        exposed.push({
          path: p,
          statusCode: res.statusCode,
          snippet: check.snippet,
        });
      }
    }
  }

  return {
    checkedCount: paths.length,
    soft404Filtered: Boolean(softFp && softFp.statusCode === 200),
    exposed: exposed.sort((a, b) => a.path.localeCompare(b.path)),
  };
}

export function evaluateCorsHeaders(
  allowOrigin: string | null,
  allowCredentials: string | null,
  testedOrigin = CORS_PROBE_ORIGIN
): DastSummary['corsProbe'] {
  const normalizedAcao = allowOrigin?.trim() || null;
  const credsEnabled = allowCredentials?.trim().toLowerCase() === 'true';
  const reflectedUntrusted = normalizedAcao === testedOrigin;
  const wildcardWithCreds = normalizedAcao === '*' && credsEnabled;
  return {
    testedOrigin,
    allowOrigin: normalizedAcao,
    allowCredentials: credsEnabled,
    vulnerable: reflectedUntrusted || wildcardWithCreds,
  };
}

export async function probeCorsOriginReflection(
  targetUrl: string,
  fetcher: SafeFetcherFn,
  timeoutMs: number
): Promise<DastSummary['corsProbe']> {
  const res = await fetcher(targetUrl, {
    timeoutMs,
    maxBytes: 4096,
    method: 'HEAD',
    extraHeaders: {
      Origin: CORS_PROBE_ORIGIN,
    },
  }).catch(() => null);

  if (!res || res.statusCode === 0) {
    return {
      testedOrigin: CORS_PROBE_ORIGIN,
      allowOrigin: null,
      allowCredentials: false,
      vulnerable: false,
    };
  }

  return evaluateCorsHeaders(
    res.headers['access-control-allow-origin'] || null,
    res.headers['access-control-allow-credentials'] || null,
    CORS_PROBE_ORIGIN
  );
}

export async function probeGraphqlIntrospection(
  origin: string,
  discoveredPaths: string[],
  fetcher: SafeFetcherFn,
  timeoutMs: number
): Promise<DastSummary['graphqlIntrospection']> {
  const candidates = new Set<string>(['/graphql', '/api/graphql']);
  for (const ep of discoveredPaths) {
    if (ep.toLowerCase().includes('graphql')) {
      candidates.add(ep);
    }
  }

  const queryPayload = JSON.stringify({
    query: 'query OriginSecIntrospectionProbe { __schema { types { name kind } } }',
  });

  for (const pathStr of Array.from(candidates).slice(0, 3)) {
    const endpointUrl = `${origin}${pathStr.startsWith('/') ? pathStr : `/${pathStr}`}`;
    const res = await fetcher(endpointUrl, {
      timeoutMs,
      maxBytes: 65536,
      method: 'POST',
      extraHeaders: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      bodyText: queryPayload,
    }).catch(() => null);

    if (!res || !res.ok || res.statusCode >= 400 || !res.body) continue;
    try {
      const json = JSON.parse(res.body) as { data?: { __schema?: { types?: unknown[] } } };
      const types = json?.data?.__schema?.types;
      if (Array.isArray(types) && types.length > 0) {
        return {
          tested: true,
          endpoint: pathStr,
          enabled: true,
          typeCount: types.length,
        };
      }
    } catch {
      // Not a GraphQL JSON response
    }
  }

  return {
    tested: true,
    endpoint: null,
    enabled: false,
    typeCount: 0,
  };
}

function probeSingleTlsVersion(
  hostname: string,
  verifiedIp: string | undefined,
  version: 'TLSv1' | 'TLSv1.1'
): Promise<boolean> {
  return new Promise((resolve) => {
    try {
      const socket = tls.connect(
        {
          host: verifiedIp || hostname,
          servername: hostname,
          port: 443,
          minVersion: version,
          maxVersion: version,
          rejectUnauthorized: false,
          timeout: 2400,
        },
        () => {
          const negotiated = socket.getProtocol();
          socket.destroy();
          resolve(negotiated === version);
        }
      );
      socket.on('timeout', () => {
        socket.destroy();
        resolve(false);
      });
      socket.on('error', () => {
        socket.destroy();
        resolve(false);
      });
    } catch {
      resolve(false);
    }
  });
}

export async function auditLegacyTlsProtocols(
  hostname: string,
  verifiedIp?: string
): Promise<{ tls10Supported: boolean; tls11Supported: boolean }> {
  const [tls10Supported, tls11Supported] = await Promise.all([
    probeSingleTlsVersion(hostname, verifiedIp, 'TLSv1'),
    probeSingleTlsVersion(hostname, verifiedIp, 'TLSv1.1'),
  ]);
  return { tls10Supported, tls11Supported };
}
