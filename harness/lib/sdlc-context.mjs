import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchWithResilience, mapWithConcurrency } from './resilience.mjs';
import { extractToolchainAndNexusFromText } from './runtime-resolver.mjs';
import { getStateDir } from './state-machine.mjs';

const REPO_CONTEXT_CANDIDATES = [
  'Agent.md',
  'AGENT.md',
  'AGENTS.md',
  '.opencode/AGENTS.md',
  '.github/copilot-instructions.md',
  'CLAUDE.md'
];

const SDLC_KEYWORD_RE =
  /\b(sdlc|confluence|jira|cab|change\s*(request|ticket|control|id)|branch|pr\s*template|pull\s*request|approv|sign-?off|release|freeze|sonatype|nexus\s*iq|hkma|compliance|audit|pipeline|ci\/cd|deployment|uat|staging|rollout|snow|servicenow)\b/i;

function canonicalPathKey(p) {
  try {
    const real = fs.realpathSync(p);
    return process.platform === 'win32' ? real.toLowerCase() : real;
  } catch {
    const resolved = path.resolve(p);
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  }
}

function slugifyUrl(u) {
  return String(u || 'page')
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100);
}

/**
 * Discovers Agent.md / AGENTS.md / copilot-instructions.md files in the target repository,
 * optional explicit paths, and optional global user config directories — deduplicating
 * Windows case-insensitive aliases (Agent.md vs AGENT.md vs AGENTS.md).
 */
export function discoverAgentContextFiles(
  repoDir,
  {
    extraPaths = [],
    includeGlobal = false,
    env = process.env
  } = {}
) {
  const absRepo = path.resolve(repoDir);
  const candidates = [];

  for (const rel of REPO_CONTEXT_CANDIDATES) {
    candidates.push({ filePath: path.join(absRepo, rel), scope: 'repo', label: rel });
  }

  const envExtra = env.FOSS_AGENT_MD
    ? String(env.FOSS_AGENT_MD)
        .split(path.delimiter)
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  for (const p of [...extraPaths, ...envExtra].filter(Boolean)) {
    candidates.push({ filePath: path.resolve(absRepo, p), scope: 'explicit', label: p });
  }

  if (includeGlobal) {
    const home = os.homedir();
    const globalCandidates = [
      path.join(home, '.config', 'opencode', 'AGENTS.md'),
      path.join(home, '.config', 'opencode', 'Agent.md'),
      path.join(home, '.agents', 'AGENTS.md'),
      path.join(home, '.agents', 'Agent.md')
    ];
    for (const gp of globalCandidates) {
      candidates.push({ filePath: gp, scope: 'global', label: path.basename(gp) });
    }
  }

  const seen = new Set();
  const discovered = [];
  for (const item of candidates) {
    if (!fs.existsSync(item.filePath)) continue;
    let stat;
    try {
      stat = fs.statSync(item.filePath);
    } catch {
      continue;
    }
    if (!stat.isFile()) continue;
    const key = canonicalPathKey(item.filePath);
    if (seen.has(key)) continue;
    seen.add(key);

    const content = fs.readFileSync(item.filePath, 'utf8');
    discovered.push({
      path: item.filePath,
      relPath: item.scope === 'repo' ? path.relative(absRepo, item.filePath).replace(/\\/g, '/') : item.filePath,
      scope: item.scope,
      bytes: Buffer.byteLength(content, 'utf8'),
      content
    });
  }
  return discovered;
}

/**
 * Extracts Confluence links, Sonatype IQ server URL/stage, extensible cyber tool URLs,
 * MCP hints, credential-hygiene warnings (GR-004), and SDLC policy bullets from Agent.md / AGENTS.md.
 */
export function extractAgentDirectives(content) {
  const text = String(content || '');
  const lines = text.split(/\r?\n/);

  const urls = new Set();
  const urlRe = /https?:\/\/[^\s)>"'`]+/gi;
  let m;
  while ((m = urlRe.exec(text)) !== null) {
    const cleaned = m[0].replace(/[.,;:]+$/, '');
    if (
      /confluence|\/wiki\/|viewpage\.action|\/display\/|\/rest\/api\/content/i.test(cleaned)
    ) {
      urls.add(cleaned);
    }
  }

  // Extract Sonatype IQ server URL & stage + extensible cyber tool URLs (never hardcoded!)
  // + HK/Global region, regulatory packs, Jira security project, and whitelisted Confluence ontology spaces!
  let sonatypeIqServerUrl = null;
  let sonatypeIqStage = null;
  let region = null;
  let jiraProject = null;
  const regulatoryPacks = [];
  const confluenceOntologySpaces = [];
  const cyberToolUrls = {};
  const secretHygieneWarnings = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // Region (e.g. "- **Region:** HK")
    const regM = line.match(/^\s*[-*]?\s*\*{0,2}region\*{0,2}\s*[:=]\s*[`"']?([A-Za-z0-9_-]{2,20})[`"']?/i);
    if (regM && !region) region = regM[1].toUpperCase();

    // Regulatory Packs (e.g. "- **Regulatory Packs:** GLOBAL-CORE, HK-HKMA, PCI-DSS-4")
    const packM = line.match(/regulatory\s+packs?\s*[:=]\s*(.+)$/i);
    if (packM) {
      for (const tok of packM[1].replace(/[`*]/g, '').split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean)) {
        if (/^[A-Z0-9-]{3,30}$/.test(tok) && !regulatoryPacks.includes(tok)) regulatoryPacks.push(tok);
      }
    }

    // Whitelisted Confluence Ontology Spaces (e.g. "- **Confluence Spaces:** HKSEC, SDLC, APPSEC")
    const spM = line.match(/confluence\s+(?:ontology\s+)?spaces?\s*[:=]\s*(.+)$/i);
    if (spM) {
      for (const tok of spM[1].replace(/[`*]/g, '').split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean)) {
        if (/^[A-Za-z0-9_-]{2,25}$/.test(tok) && !confluenceOntologySpaces.includes(tok.toUpperCase())) {
          confluenceOntologySpaces.push(tok.toUpperCase());
        }
      }
    }

    // Jira Security Project (e.g. "- **Jira Security Project:** HKSEC")
    const jpM = line.match(/jira\s+(?:security\s+)?project\s*[:=]\s*[`"']?([A-Z][A-Z0-9_]{1,15})[`"']?/i);
    if (jpM && !jiraProject) jiraProject = jpM[1].toUpperCase();

    // GR-004 Credential Hygiene check: warn if someone put plaintext credentials inside Agent.md
    if (/(?:sonatype_iq_password|iq_password|api_token|secret_key|password)\s*[:=]\s*[^\s$`<]{6,}/i.test(line) && !/\$\{|\benv\b|vault|1password|placeholder|example/i.test(line)) {
      secretHygieneWarnings.push(
        'GR-004 warning: Possible plaintext credential detected in Agent.md — store only server URLs in Agent.md and inject secrets via environment variables or Vault.'
      );
    }

    // Explicit Sonatype IQ / Nexus IQ server URL lines
    if (/(?:sonatype[\s_-]*iq|nexus[\s_-]*iq|iq[\s_-]*server)/i.test(line)) {
      const iqUrlMatch = line.match(/https?:\/\/[^\s)>"'`,;]+/i);
      if (iqUrlMatch && !sonatypeIqServerUrl) {
        sonatypeIqServerUrl = iqUrlMatch[0].replace(/[.,;:/]+$/, '');
        cyberToolUrls.sonatypeIq = sonatypeIqServerUrl;
      }
    }
    const stageMatch = line.match(/(?:sonatype[\s_-]*iq|iq)[\s_-]*stage\s*[:=]\s*[`"']?([a-z0-9-]+)[`"']?/i);
    if (stageMatch && !sonatypeIqStage) {
      sonatypeIqStage = stageMatch[1].toLowerCase();
    }

    // Extensible cyber tool URLs for equipping other cyber skills (SonarQube, SAST, Nexus, etc.)
    // Collect ALL internal Nexus / Artifactory URLs across comma/space-separated lines (never stop at the first!)
    if (/(?:^|[^a-z])(?:nexus|artifactory)[\s_-]*(?:repos?|registr(?:y|ies)|urls?|mirrors?)/i.test(line)) {
      const allLineUrls = line.match(/https?:\/\/[^\s)>"'`,;]+/gi) || [];
      if (!Array.isArray(cyberToolUrls.nexusUrls)) cyberToolUrls.nexusUrls = [];
      for (const rawU of allLineUrls) {
        const cleaned = rawU.replace(/[.,;:/]+$/, '');
        if (cleaned && !cyberToolUrls.nexusUrls.includes(cleaned)) {
          cyberToolUrls.nexusUrls.push(cleaned);
        }
        if (cleaned && !cyberToolUrls.nexus) cyberToolUrls.nexus = cleaned;
      }
    }
    const toolPatterns = [
      ['sonarqube', /sonarqube|sonar[\s_-]*url/i],
      ['sast', /\b(?:sast|checkmarx|veracode|semgrep)[\s_-]*(?:server|url)/i],
      ['secrets', /\b(?:vault|secret[\s_-]*scanner|trufflehog|gitleaks)[\s_-]*(?:server|url)/i]
    ];
    for (const [key, re] of toolPatterns) {
      if (!cyberToolUrls[key] && re.test(line)) {
        const u = line.match(/https?:\/\/[^\s)>"'`,;]+/i);
        if (u) cyberToolUrls[key] = u[0].replace(/[.,;:/]+$/, '');
      }
    }
  }

  const mentionsConfluenceMcp =
    /confluence/i.test(text) && /\b(mcp|atlassian|plugin|tool|connector)\b/i.test(text);

  const sdlcDirectives = [];
  let inSdlcSection = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^#{1,6}\s+/.test(line)) {
      inSdlcSection = SDLC_KEYWORD_RE.test(line);
      continue;
    }
    const isBullet = /^([-*]|\d+\.)\s+/.test(line);
    if ((inSdlcSection && isBullet) || (isBullet && SDLC_KEYWORD_RE.test(line))) {
      const cleaned = line.replace(/^([-*]|\d+\.)\s+/, '').trim();
      if (cleaned.length >= 6 && sdlcDirectives.length < 25) {
        sdlcDirectives.push(cleaned.slice(0, 260));
      }
    }
  }

  return {
    confluenceUrls: Array.from(urls),
    confluenceOntologySpaces,
    region,
    regulatoryPacks,
    jiraProject,
    sonatypeIqServerUrl,
    sonatypeIqStage: sonatypeIqStage || 'build',
    nexusUrls: Array.isArray(cyberToolUrls.nexusUrls) ? cyberToolUrls.nexusUrls : cyberToolUrls.nexus ? [cyberToolUrls.nexus] : [],
    cyberToolUrls,
    secretHygieneWarnings,
    mentionsConfluenceMcp,
    sdlcDirectives
  };
}

/**
 * Resolves the active Sonatype IQ server URL using deterministic precedence:
 *   1. Explicit CLI flag (`cliIqUrl`)
 *   2. Environment variable (`SONATYPE_IQ_URL`)
 *   3. Repo-level `Agent.md` / `AGENTS.md`
 *   4. Org / global `Agent.md` (`orgAgentMdPath` or `~/.config/opencode/AGENTS.md`)
 */
export function resolveSonatypeIqServerUrl({
  cliIqUrl = null,
  env = process.env,
  repoDir = null,
  orgAgentMdPath = null,
  sdlcContext = null
} = {}) {
  if (cliIqUrl) return { url: String(cliIqUrl).trim().replace(/\/+$/, ''), source: 'cli-flag', stage: 'build', warnings: [] };
  if (env?.SONATYPE_IQ_URL) {
    return { url: String(env.SONATYPE_IQ_URL).trim().replace(/\/+$/, ''), source: 'env', stage: env.SONATYPE_IQ_STAGE || 'build', warnings: [] };
  }
  if (sdlcContext?.sonatypeIqServerUrl) {
    return {
      url: sdlcContext.sonatypeIqServerUrl,
      source: 'repo-agent-md',
      stage: sdlcContext.sonatypeIqStage || 'build',
      warnings: sdlcContext.secretHygieneWarnings || []
    };
  }
  if (repoDir && fs.existsSync(repoDir)) {
    const repoFiles = discoverAgentContextFiles(repoDir, {
      extraPaths: orgAgentMdPath ? [orgAgentMdPath] : [],
      includeGlobal: true,
      env
    });
    for (const f of repoFiles) {
      const parsed = extractAgentDirectives(f.content);
      if (parsed.sonatypeIqServerUrl) {
        return {
          url: parsed.sonatypeIqServerUrl,
          source: f.scope === 'repo' ? `repo:${f.relPath}` : `${f.scope}:${path.basename(f.path)}`,
          stage: parsed.sonatypeIqStage || 'build',
          warnings: parsed.secretHygieneWarnings || []
        };
      }
    }
  } else if (orgAgentMdPath && fs.existsSync(orgAgentMdPath)) {
    const parsed = extractAgentDirectives(fs.readFileSync(orgAgentMdPath, 'utf8'));
    if (parsed.sonatypeIqServerUrl) {
      return {
        url: parsed.sonatypeIqServerUrl,
        source: `org:${path.basename(orgAgentMdPath)}`,
        stage: parsed.sonatypeIqStage || 'build',
        warnings: parsed.secretHygieneWarnings || []
      };
    }
  }
  return { url: null, source: 'not-configured', stage: 'build', warnings: [] };
}

/**
 * Parses a Confluence page reference (Server/DC viewpage URL, Cloud/DC /wiki/spaces URL,
 * /display/<SPACE>/<Title> URL, REST API URL, or local cached file) into candidate REST API endpoints.
 */
export function parseConfluenceRef(rawRef) {
  const ref = String(rawRef || '').trim();
  if (!ref) return null;

  if (/^file:\/\//i.test(ref)) {
    return {
      kind: 'local-file',
      originalRef: ref,
      filePath: fileURLToPath(ref),
      pageId: null,
      spaceKey: null,
      title: null,
      candidateUrls: []
    };
  }

  if (!/^https?:\/\//i.test(ref)) {
    return {
      kind: 'local-file',
      originalRef: ref,
      filePath: path.resolve(ref),
      pageId: null,
      spaceKey: null,
      title: null,
      candidateUrls: []
    };
  }

  let parsed;
  try {
    parsed = new URL(ref);
  } catch {
    return { kind: 'unknown', originalRef: ref, filePath: null, pageId: null, spaceKey: null, title: null, candidateUrls: [] };
  }

  const origin = parsed.origin;
  const pathname = parsed.pathname;

  // Already a REST API endpoint
  const restMatch = pathname.match(/\/rest\/api\/content\/(\d+)/i);
  if (restMatch) {
    return {
      kind: 'http-confluence',
      originalRef: ref,
      filePath: null,
      pageId: restMatch[1],
      spaceKey: null,
      title: null,
      candidateUrls: [ref]
    };
  }

  // Pattern 1: /pages/viewpage.action?pageId=123456
  const pageIdParam = parsed.searchParams.get('pageId');
  if (pageIdParam && /^\d+$/.test(pageIdParam)) {
    const basePrefix = pathname.replace(/\/pages\/viewpage\.action$/i, '');
    return {
      kind: 'http-confluence',
      originalRef: ref,
      filePath: null,
      pageId: pageIdParam,
      spaceKey: null,
      title: null,
      candidateUrls: [
        `${origin}${basePrefix}/rest/api/content/${pageIdParam}?expand=body.storage,version,space`,
        `${origin}/rest/api/content/${pageIdParam}?expand=body.storage,version,space`
      ]
    };
  }

  // Pattern 2: /wiki/spaces/<SPACE>/pages/<pageId>/<slug> OR /spaces/<SPACE>/pages/<pageId>
  const spacesMatch = pathname.match(/(\/wiki)?\/spaces\/([^/]+)\/pages\/(\d+)/i);
  if (spacesMatch) {
    const hasWiki = Boolean(spacesMatch[1]);
    const spaceKey = decodeURIComponent(spacesMatch[2]);
    const pageId = spacesMatch[3];
    const urls = hasWiki
      ? [
          `${origin}/wiki/rest/api/content/${pageId}?expand=body.storage,version,space`,
          `${origin}/rest/api/content/${pageId}?expand=body.storage,version,space`
        ]
      : [
          `${origin}/rest/api/content/${pageId}?expand=body.storage,version,space`,
          `${origin}/wiki/rest/api/content/${pageId}?expand=body.storage,version,space`
        ];
    return {
      kind: 'http-confluence',
      originalRef: ref,
      filePath: null,
      pageId,
      spaceKey,
      title: null,
      candidateUrls: Array.from(new Set(urls))
    };
  }

  // Pattern 3: /display/<SPACE>/<Page+Title>
  const displayMatch = pathname.match(/(.*)\/display\/([^/]+)\/([^/?#]+)/i);
  if (displayMatch) {
    const prefix = displayMatch[1] || '';
    const spaceKey = decodeURIComponent(displayMatch[2]);
    const title = decodeURIComponent(displayMatch[3].replace(/\+/g, ' '));
    const q = `spaceKey=${encodeURIComponent(spaceKey)}&title=${encodeURIComponent(title)}&expand=body.storage,version,space`;
    return {
      kind: 'http-confluence',
      originalRef: ref,
      filePath: null,
      pageId: null,
      spaceKey,
      title,
      candidateUrls: [
        `${origin}${prefix}/rest/api/content?${q}`,
        `${origin}/wiki/rest/api/content?${q}`
      ]
    };
  }

  return {
    kind: 'http-generic',
    originalRef: ref,
    filePath: null,
    pageId: null,
    spaceKey: null,
    title: null,
    candidateUrls: [ref]
  };
}

function buildConfluenceAuthHeaders(env = process.env) {
  const headers = { Accept: 'application/json' };
  if (env.CONFLUENCE_PAT || env.CONFLUENCE_TOKEN) {
    headers.Authorization = `Bearer ${env.CONFLUENCE_PAT || env.CONFLUENCE_TOKEN}`;
  } else if (env.CONFLUENCE_USER && (env.CONFLUENCE_API_TOKEN || env.CONFLUENCE_PASSWORD)) {
    const secret = env.CONFLUENCE_API_TOKEN || env.CONFLUENCE_PASSWORD;
    headers.Authorization = `Basic ${Buffer.from(`${env.CONFLUENCE_USER}:${secret}`).toString('base64')}`;
  }
  return headers;
}

export function stripConfluenceHtml(html) {
  const text = String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<(h[1-6])[^>]*>/gi, '\n## ')
    .replace(/<\/(h[1-6]|p|div|tr)>/gi, '\n')
    .replace(/<li[^>]*>/gi, '\n- ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<t[hd][^>]*>/gi, ' | ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return text;
}

function extractPagePayload(rawData, fallbackUrl) {
  if (typeof rawData === 'string') {
    const trimmed = rawData.trim();
    if (trimmed.startsWith('{')) {
      try {
        return extractPagePayload(JSON.parse(trimmed), fallbackUrl);
      } catch {
        // treat as plain text/markdown
      }
    }
    const cleanText = /<[a-z][\s\S]*>/i.test(trimmed) ? stripConfluenceHtml(trimmed) : trimmed;
    const titleMatch = cleanText.match(/^#{1,3}\s+(.+)$/m);
    const directives = extractAgentDirectives(cleanText).sdlcDirectives;
    const toolchainHints = extractToolchainAndNexusFromText(cleanText, { sourceLabel: `confluence:${fallbackUrl || 'page'}` });
    return {
      title: titleMatch ? titleMatch[1].trim() : path.basename(fallbackUrl || 'Confluence Page'),
      spaceKey: null,
      version: null,
      url: fallbackUrl,
      fullText: cleanText,
      excerpt: cleanText.slice(0, 1800),
      sdlcDirectives: directives,
      toolchainHints
    };
  }

  // Handle Confluence search list shape `{ results: [ { ... } ] }`
  const page = Array.isArray(rawData?.results) ? rawData.results[0] : rawData;
  if (!page) return null;

  const storage =
    page?.body?.storage?.value ||
    page?.body?.view?.value ||
    page?.content ||
    page?.markdown ||
    '';
  const cleanText = /<[a-z][\s\S]*>/i.test(storage) ? stripConfluenceHtml(storage) : String(storage);
  const directives = extractAgentDirectives(cleanText).sdlcDirectives;
  const toolchainHints = extractToolchainAndNexusFromText(cleanText, { sourceLabel: `confluence:${page.title || fallbackUrl || 'page'}` });

  return {
    id: page.id || null,
    title: page.title || 'Confluence SDLC Page',
    spaceKey: page.space?.key || page.spaceKey || null,
    version: page.version?.number ?? null,
    url: fallbackUrl,
    fullText: cleanText,
    excerpt: cleanText.slice(0, 1800),
    sdlcDirectives: directives,
    toolchainHints
  };
}

function resolveCachedConfluenceFile(
  parsed,
  { confluenceMap = {}, cacheDir = process.env.CONFLUENCE_CACHE_DIR, baseDir = process.cwd() } = {}
) {
  const mapped = confluenceMap?.[parsed.originalRef];
  if (mapped) {
    const abs = path.resolve(baseDir, mapped);
    if (fs.existsSync(abs)) return abs;
  }
  if (parsed.kind === 'local-file') {
    const abs = path.isAbsolute(parsed.originalRef) || /^file:\/\//i.test(parsed.originalRef)
      ? parsed.filePath
      : path.resolve(baseDir, parsed.originalRef);
    if (abs && fs.existsSync(abs)) return abs;
  }
  if (cacheDir && fs.existsSync(cacheDir)) {
    const names = [
      parsed.pageId ? `${parsed.pageId}.json` : null,
      parsed.pageId ? `${parsed.pageId}.md` : null,
      `${slugifyUrl(parsed.originalRef)}.json`,
      `${slugifyUrl(parsed.originalRef)}.md`
    ].filter(Boolean);
    for (const n of names) {
      const p = path.join(cacheDir, n);
      if (fs.existsSync(p)) return p;
    }
  }
  return null;
}

/**
 * Fetches or loads a Confluence page (REST API via PAT/Basic auth or offline cache/map).
 * Gracefully degrades if unauthenticated or unreachable, recommending Confluence MCP if available.
 */
export async function fetchConfluencePage(
  rawRef,
  {
    confluenceMap = {},
    cacheDir = process.env.CONFLUENCE_CACHE_DIR,
    baseDir = process.cwd(),
    fetchImpl = globalThis.fetch,
    allowNetwork = true,
    timeoutMs = 15000,
    circuitBreaker = null,
    signal = null,
    cache = null,
    env = process.env
  } = {}
) {
  const parsed = parseConfluenceRef(rawRef);
  if (!parsed) {
    return { loaded: false, source: 'invalid', url: rawRef || null, page: null, warning: 'Empty Confluence reference' };
  }

  if (cache && cache.has(parsed.originalRef)) {
    const hit = cache.get(parsed.originalRef);
    return hit && typeof hit.then === 'function' ? await hit : hit;
  }

  const doFetch = async () => {
  const cached = resolveCachedConfluenceFile(parsed, { confluenceMap, cacheDir, baseDir });
  if (cached) {
    try {
      const raw = fs.readFileSync(cached, 'utf8');
      const page = extractPagePayload(raw, parsed.originalRef);
      return { loaded: Boolean(page), source: 'local-cache', localPath: cached, url: parsed.originalRef, page, warning: null };
    } catch (err) {
      return { loaded: false, source: 'cache-error', url: parsed.originalRef, page: null, warning: err.message };
    }
  }

  if (parsed.kind === 'local-file') {
    return {
      loaded: false,
      source: 'missing-file',
      url: parsed.originalRef,
      page: null,
      warning: `Local Confluence file not found: ${parsed.originalRef}`
    };
  }

  if (!allowNetwork) {
    return {
      loaded: false,
      source: 'deferred',
      url: parsed.originalRef,
      page: null,
      warning:
        'Live Confluence fetch skipped (no CONFLUENCE_PAT/CONFLUENCE_USER set and not in cache). Query via an installed Confluence MCP server or re-run with --fetch-confluence / CONFLUENCE_PAT / --confluence-map.'
    };
  }

  if (typeof fetchImpl !== 'function') {
    return {
      loaded: false,
      source: 'no-fetch',
      url: parsed.originalRef,
      page: null,
      warning: 'HTTP fetch unavailable; query via Confluence MCP or provide CONFLUENCE_CACHE_DIR.'
    };
  }

  const headers = buildConfluenceAuthHeaders(env);
  const errors = [];
  for (const url of parsed.candidateUrls) {
    try {
      const resp = await fetchWithResilience(
        url,
        { method: 'GET', headers },
        { fetchImpl, timeoutMs, maxAttempts: 3, baseDelayMs: 300, maxDelayMs: 2500, circuitBreaker, signal }
      );

      if (resp.status === 401 || resp.status === 403) {
        errors.push(
          `${url}: HTTP ${resp.status} (set CONFLUENCE_PAT or CONFLUENCE_USER+CONFLUENCE_API_TOKEN, or query via Confluence MCP)`
        );
        break;
      }
      if (!resp.ok) {
        errors.push(`${url}: HTTP ${resp.status}`);
        continue;
      }
      const text = await resp.text();
      const page = extractPagePayload(text, parsed.originalRef);
      if (page) {
        return { loaded: true, source: 'http-api', url: parsed.originalRef, page, warning: null };
      }
      errors.push(`${url}: empty Confluence response`);
    } catch (err) {
      errors.push(`${url}: ${err.name === 'AbortError' ? `timeout after ${timeoutMs}ms` : err.message}`);
    }
  }

  return {
    loaded: false,
    source: 'http-error',
    url: parsed.originalRef,
    page: null,
    warning: `Could not fetch Confluence page (${parsed.originalRef}): ${errors.join(' | ')}`
  };
  };

  if (cache) {
    const inflight = doFetch();
    cache.set(parsed.originalRef, inflight);
    try {
      const resolved = await inflight;
      cache.set(parsed.originalRef, resolved);
      return resolved;
    } catch (err) {
      cache.delete(parsed.originalRef);
      throw err;
    }
  }
  return doFetch();
}

/**
 * Loads full SDLC context for a repository:
 *  1. Discovers & parses Agent.md / AGENTS.md / .github/copilot-instructions.md
 *  2. Extracts SDLC directives & internal Confluence page URLs
 *  3. Loads Confluence pages from cache/map (and live REST API when authorized or requested)
 *  4. Persists `.foss-remediator/sdlc-context.json` for report & PR alignment
 */
export async function loadSdlcContext(
  repoDir,
  {
    extraAgentMdPaths = [],
    includeGlobal = false,
    confluenceMap = {},
    cacheDir = process.env.CONFLUENCE_CACHE_DIR,
    fetchConfluence = false,
    fetchImpl = globalThis.fetch,
    circuitBreaker = null,
    signal = null,
    cache = null,
    env = process.env,
    persist = true
  } = {}
) {
  const absRepo = path.resolve(repoDir);
  const files = discoverAgentContextFiles(absRepo, {
    extraPaths: extraAgentMdPaths,
    includeGlobal,
    env
  });

  const allDirectives = [];
  const allConfluenceUrls = new Set();
  const allNexusUrls = new Set();
  const agentNexusUrls = new Set();
  const confluenceNexusUrls = new Set();
  const toolchainInstructionsFromAgentMd = [];
  const agentToolchainHints = {
    jdkMajor: null,
    javaHome: null,
    nodeMajor: null,
    pythonVersion: null,
    dotnetVersion: null,
    mavenSettingsPath: null,
    extraMavenArgs: [],
    customBuildCommand: null
  };
  let mentionsConfluenceMcp = false;

  const agentFiles = files.map((f) => {
    const ext = extractAgentDirectives(f.content);
    const tc = extractToolchainAndNexusFromText(f.content, { sourceLabel: f.relPath });
    for (const u of ext.confluenceUrls) allConfluenceUrls.add(u);
    for (const nu of [...(ext.nexusUrls || []), ...(tc.nexusUrls || [])]) {
      allNexusUrls.add(nu);
      agentNexusUrls.add(nu);
    }
    if (tc.jdkMajor != null && agentToolchainHints.jdkMajor == null) agentToolchainHints.jdkMajor = tc.jdkMajor;
    if (tc.javaHome && !agentToolchainHints.javaHome) agentToolchainHints.javaHome = tc.javaHome;
    if (tc.nodeMajor != null && agentToolchainHints.nodeMajor == null) agentToolchainHints.nodeMajor = tc.nodeMajor;
    if (tc.pythonVersion && !agentToolchainHints.pythonVersion) agentToolchainHints.pythonVersion = tc.pythonVersion;
    if (tc.dotnetVersion && !agentToolchainHints.dotnetVersion) agentToolchainHints.dotnetVersion = tc.dotnetVersion;
    if (tc.mavenSettingsPath && !agentToolchainHints.mavenSettingsPath) agentToolchainHints.mavenSettingsPath = tc.mavenSettingsPath;
    if (tc.customBuildCommand && !agentToolchainHints.customBuildCommand) agentToolchainHints.customBuildCommand = tc.customBuildCommand;
    for (const ma of tc.extraMavenArgs || []) {
      if (!agentToolchainHints.extraMavenArgs.includes(ma)) agentToolchainHints.extraMavenArgs.push(ma);
    }
    if (tc.setupNotes.length > 0 || tc.customBuildCommand || tc.mavenSettingsPath || tc.jdkMajor != null) {
      toolchainInstructionsFromAgentMd.push(f.content);
    }
    if (ext.mentionsConfluenceMcp) mentionsConfluenceMcp = true;
    for (const d of ext.sdlcDirectives) {
      if (!allDirectives.includes(d)) allDirectives.push(d);
    }
    return {
      path: f.relPath,
      scope: f.scope,
      bytes: f.bytes,
      confluenceUrls: ext.confluenceUrls,
      nexusUrls: Array.from(new Set([...(ext.nexusUrls || []), ...(tc.nexusUrls || [])])),
      directiveCount: ext.sdlcDirectives.length
    };
  });

  // Also include any explicit env/Confluence setup guide URLs supplied via CONFLUENCE_SETUP_URLS
  if (env?.CONFLUENCE_SETUP_URLS) {
    for (const u of String(env.CONFLUENCE_SETUP_URLS).split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean)) {
      allConfluenceUrls.add(u);
    }
  }

  const hasAuth = Boolean(
    env.CONFLUENCE_PAT ||
      env.CONFLUENCE_TOKEN ||
      (env.CONFLUENCE_USER && (env.CONFLUENCE_API_TOKEN || env.CONFLUENCE_PASSWORD))
  );
  const allowNetwork = Boolean(fetchConfluence || hasAuth);

  const confluencePages = [];
  const warnings = [];
  const confluenceToolchainHints = {
    jdkMajor: null,
    javaHome: null,
    nodeMajor: null,
    pythonVersion: null,
    dotnetVersion: null,
    mavenSettingsPath: null,
    extraMavenArgs: [],
    customBuildCommand: null
  };
  const uniqueConfluenceUrls = Array.from(allConfluenceUrls);
  const fetchedPages = await mapWithConcurrency(uniqueConfluenceUrls, 12, (url) =>
    fetchConfluencePage(url, {
      confluenceMap,
      cacheDir,
      baseDir: absRepo,
      fetchImpl,
      allowNetwork,
      circuitBreaker,
      signal,
      cache,
      env
    })
  );
  for (const res of fetchedPages) {
    if (res.loaded && res.page) {
      const th = res.page.toolchainHints || extractToolchainAndNexusFromText(res.page.fullText || res.page.excerpt || '', { sourceLabel: res.page.title || res.url });
      for (const nu of th.nexusUrls || []) {
        allNexusUrls.add(nu);
        confluenceNexusUrls.add(nu);
      }
      if (th.jdkMajor != null && confluenceToolchainHints.jdkMajor == null) confluenceToolchainHints.jdkMajor = th.jdkMajor;
      if (th.javaHome && !confluenceToolchainHints.javaHome) confluenceToolchainHints.javaHome = th.javaHome;
      if (th.nodeMajor != null && confluenceToolchainHints.nodeMajor == null) confluenceToolchainHints.nodeMajor = th.nodeMajor;
      if (th.pythonVersion && !confluenceToolchainHints.pythonVersion) confluenceToolchainHints.pythonVersion = th.pythonVersion;
      if (th.dotnetVersion && !confluenceToolchainHints.dotnetVersion) confluenceToolchainHints.dotnetVersion = th.dotnetVersion;
      if (th.mavenSettingsPath && !confluenceToolchainHints.mavenSettingsPath) confluenceToolchainHints.mavenSettingsPath = th.mavenSettingsPath;
      if (th.customBuildCommand && !confluenceToolchainHints.customBuildCommand) confluenceToolchainHints.customBuildCommand = th.customBuildCommand;
      for (const ma of th.extraMavenArgs || []) {
        if (!confluenceToolchainHints.extraMavenArgs.includes(ma)) confluenceToolchainHints.extraMavenArgs.push(ma);
      }
      confluencePages.push({
        url: res.url,
        source: res.source,
        title: res.page.title,
        spaceKey: res.page.spaceKey,
        version: res.page.version,
        sdlcDirectives: res.page.sdlcDirectives,
        toolchainHints: th,
        excerpt: res.page.excerpt
      });
      for (const d of res.page.sdlcDirectives || []) {
        if (!allDirectives.includes(d)) allDirectives.push(d);
      }
    } else {
      confluencePages.push({
        url: res.url,
        source: res.source,
        title: null,
        loaded: false,
        warning: res.warning
      });
      if (res.warning) warnings.push(res.warning);
    }
  }

  const context = {
    schemaVersion: '1.1.0',
    generatedAt: new Date().toISOString(),
    repoDir: absRepo,
    agentFiles,
    mentionsConfluenceMcp,
    confluenceUrls: Array.from(allConfluenceUrls),
    nexusUrls: Array.from(allNexusUrls),
    agentNexusUrls: Array.from(agentNexusUrls),
    confluenceNexusUrls: Array.from(confluenceNexusUrls),
    agentToolchainHints,
    confluenceToolchainHints,
    toolchainInstructionsFromAgentMd,
    confluencePages,
    sdlcDirectives: allDirectives.slice(0, 30),
    warnings,
    agentGuidance:
      allConfluenceUrls.size > 0 && confluencePages.some((p) => p.loaded === false)
        ? 'Agent.md references internal Confluence SDLC/setup page(s) not fetched locally. If a Confluence MCP server is enabled, read those page(s) via MCP to align toolchain setup, internal Nexus URLs, branch naming, and merge gates; or provide CONFLUENCE_PAT / --confluence-map.'
        : null
  };

  if (persist && (agentFiles.length > 0 || confluencePages.length > 0)) {
    const stateDir = getStateDir(absRepo);
    fs.mkdirSync(stateDir, { recursive: true });
    fs.writeFileSync(path.join(stateDir, 'sdlc-context.json'), JSON.stringify(context, null, 2) + '\n', 'utf8');
  }

  return context;
}

export function readPersistedSdlcContext(repoDir) {
  const p = path.join(getStateDir(repoDir), 'sdlc-context.json');
  if (!fs.existsSync(p)) return null;
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    return null;
  }
}
