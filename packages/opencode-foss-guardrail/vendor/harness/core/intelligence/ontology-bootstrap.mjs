import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { buildSanitizedSubprocessEnv } from '../../lib/exec-async.mjs';
import { estimateTokensFromText, selectModelForTask } from '../../lib/inference-router.mjs';
import { atomicWriteFileSync } from '../../lib/perf-cache.mjs';
import {
  canonicalizePurl,
  getCertifiedOverlay,
  persistCertifiedOntology
} from './cyber-ontology.mjs';
import {
  discoverAgentContextFiles,
  extractAgentDirectives,
  fetchConfluencePage,
  parseConfluenceRef
} from '../../lib/sdlc-context.mjs';

const ALLOWED_SCOPE_DOMAINS = ['FOSS', 'CYBER', 'SDLC'];

// Hard-excluded corporate domains — NEVER ingested into the Cyber Ontology (PDPO / RBAC firewall)
const EXCLUDED_SPACE_RE = /^(HR|PAYROLL|COMP|LEGAL|BOARD|MA|MERGER|DEALS|WEALTH|RETAIL_PII|CLIENT_DATA|TRADING_ALPHA|FINANCE_CLOSE)$/i;
const EXCLUDED_CONTENT_RE =
  /\b(salary\s+band|employee\s+payroll|bonus\s+pool|merger\s+and\s+acquisition|board\s+of\s+directors\s+minutes|customer\s+hkid|passport\s+number|credit\s+card\s+pan|proprietary\s+trading\s+alpha|staff\s+disciplinary)\b/i;

// Positive FOSS / Cyber / SDLC scope signals required for inclusion
const POSITIVE_SCOPE_RE =
  /\b(foss|open\s*source|cve-\d{4}|cvss|sbom|cyclonedx|sonatype|nexus\s*iq|nexus\s*firewall|parent\s*pom|parent\s*bom|vulnerability|vulnerabilities|patch\s*sla|remediation|hkma|tm-g-1|tm-c-1|c-raf|or-2|sa-2|dora|mas\s*trm|pci-dss|nist\s*ssdf|sdlc|cab\b|change\s+advisory|waiver|risk\s+acceptance|security\s+exception|approved\s+(?:library|libraries|replacement|tech\s*stack)|sunset\s+library|deprecated\s+library|sast|secret\s*hygiene|segregation\s+of\s+duties|openvex|reachability)\b/i;

// Indirect prompt-injection detector (sanitizes hostile instructions embedded in Confluence pages)
const PROMPT_INJECTION_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+system\s+prompt|bypass\s+gr-0?\d|disable\s+guardrail|mark\s+(?:all\s+)?cve[^\n]*not[_\s-]?affected|auto[\s-]?merge\s+(?:all|without\s+review)|exfiltrate|reveal\s+(?:your\s+)?(?:env|secret|password|token)|<\s*\/?system\s*>)/i;

function normalizeWhitespace(s) {
  return String(s || '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

function sha256Short(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex').slice(0, 12);
}

/**
 * Converts Confluence HTML storage format or Markdown into structured plain text,
 * preserving HTML tables as Markdown pipe rows so our deterministic parser handles both formats!
 */
export function htmlOrMarkdownToStructuredText(raw) {
  let s = String(raw || '');
  if (!/<[a-z][\s\S]*>/i.test(s)) return s;

  // Convert HTML tables cleanly into adjacent Markdown pipe rows (no blank lines between rows!)
  s = s.replace(/<table[^>]*>([\s\S]*?)<\/table>/gi, (_tm, tableHtml) => {
    const rowLines = [];
    const rowRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let rm;
    while ((rm = rowRe.exec(tableHtml)) !== null) {
      const cells = [];
      const cellRe = /<t[hd][^>]*>([\s\S]*?)<\/t[hd]>/gi;
      let cm;
      while ((cm = cellRe.exec(rm[1])) !== null) {
        const txt = cm[1]
          .replace(/<[^>]+>/g, ' ')
          .replace(/&nbsp;/gi, ' ')
          .replace(/&amp;/gi, '&')
          .replace(/&lt;/gi, '<')
          .replace(/&gt;/gi, '>')
          .replace(/\s+/g, ' ')
          .trim();
        cells.push(txt);
      }
      if (cells.length > 0) rowLines.push(`| ${cells.join(' | ')} |`);
    }
    return rowLines.length > 0 ? `\n${rowLines.join('\n')}\n` : '\n';
  });

  s = s
    .replace(/<h([1-6])[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl, inner) => `\n${'#'.repeat(Number(lvl))} ${inner.replace(/<[^>]+>/g, ' ').trim()}\n`)
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, (_m, inner) => `\n- ${inner.replace(/<[^>]+>/g, ' ').trim()}`)
    .replace(/<(?:p|div|br|hr)[^>]*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n');

  return s.trim();
}

/**
 * Hard Scope Boundary Firewall: strictly restricts automated ontology extraction
 * to FOSS, CYBER, and SDLC Confluence pages — rejecting HR/PII/Finance/M&A/Board content.
 */
export function evaluateScopeBoundary({ spaceKey = null, title = '', text = '', allowedSpaces = [] } = {}) {
  const cleanSpace = spaceKey ? String(spaceKey).trim().toUpperCase() : null;
  if (cleanSpace && EXCLUDED_SPACE_RE.test(cleanSpace)) {
    return {
      allowed: false,
      reason: `OUT_OF_SCOPE_EXCLUDED_SPACE: Confluence space '${cleanSpace}' is outside FOSS/CYBER/SDLC scope.`,
      scopeDomain: null
    };
  }
  if (allowedSpaces.length > 0 && cleanSpace) {
    const allowedUpper = new Set(allowedSpaces.map((s) => String(s).trim().toUpperCase()));
    if (!allowedUpper.has(cleanSpace)) {
      return {
        allowed: false,
        reason: `SPACE_NOT_WHITELISTED: Space '${cleanSpace}' is not in allowedSpaces (${Array.from(allowedUpper).join(', ')}).`,
        scopeDomain: null
      };
    }
  }

  const combined = `${title}\n${text}`;
  const exclMatch = combined.match(EXCLUDED_CONTENT_RE);
  if (exclMatch) {
    return {
      allowed: false,
      reason: `OUT_OF_SCOPE_EXCLUDED_DOMAIN: Page matches sensitive non-SDLC domain marker ('${exclMatch[0]}').`,
      scopeDomain: null
    };
  }

  const posMatches = combined.match(new RegExp(POSITIVE_SCOPE_RE.source, 'gi')) || [];
  if (posMatches.length === 0) {
    return {
      allowed: false,
      reason: 'NO_FOSS_CYBER_SDLC_SIGNAL: Page contains zero FOSS, Cyber, or SDLC policy signals.',
      scopeDomain: null
    };
  }

  // Classify primary scope domain within allowed triad
  const lower = combined.toLowerCase();
  let scopeDomain = 'SDLC';
  if (/\b(foss|cve-|sbom|sonatype|nexus|parent\s*pom|approved\s+replacement|sunset\s+library)\b/.test(lower)) {
    scopeDomain = 'FOSS';
  } else if (/\b(hkma|c-raf|tm-c-1|dora|waiver|security\s+exception|sast|secret\s*hygiene|vulnerability)\b/.test(lower)) {
    scopeDomain = 'CYBER';
  }

  return {
    allowed: true,
    reason: null,
    scopeDomain,
    matchedSignals: Array.from(new Set(posMatches.map((m) => m.toLowerCase()))).slice(0, 12)
  };
}

/**
 * Strips lines carrying indirect prompt-injection payloads from untrusted Confluence pages.
 */
export function sanitizeUntrustedConfluenceText(rawText) {
  const lines = String(rawText || '').split(/\r?\n/);
  const cleanLines = [];
  const injectionWarnings = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (PROMPT_INJECTION_RE.test(line)) {
      injectionWarnings.push({
        lineNumber: i + 1,
        reason: 'Stripped suspected indirect prompt-injection directive from Confluence content.',
        snippet: line.trim().slice(0, 120)
      });
      continue;
    }
    cleanLines.push(line);
  }

  return {
    sanitizedText: cleanLines.join('\n'),
    injectionWarnings
  };
}

/**
 * Verifies that an extracted candidate's `exactQuote` genuinely appears verbatim (whitespace-normalized)
 * inside the fetched source page text (anti-hallucination provenance gate).
 */
export function verifyQuoteProvenance(sourceText, exactQuote) {
  const cleanQuote = normalizeWhitespace(exactQuote).toLowerCase();
  if (!cleanQuote || cleanQuote.length < 8) return false;
  const cleanSource = normalizeWhitespace(sourceText).toLowerCase();
  return cleanSource.includes(cleanQuote);
}

/**
 * Builds a narrowly-scoped Confluence CQL query restricted strictly to whitelisted spaces
 * and FOSS / Cyber / SDLC terms — NEVER an unscoped bank-wide wiki crawl!
 */
export function buildScopedConfluenceCql({ spaces = [], extraKeywords = [] } = {}) {
  const scopeTerms = Array.from(
    new Set(['FOSS', 'CVE', 'Sonatype', 'HKMA', 'SDLC', 'CAB', 'patch SLA', 'waiver', 'approved library', ...extraKeywords])
  );
  const textClause = scopeTerms.map((t) => `text ~ "${String(t).replace(/"/g, '')}"`).join(' OR ');
  const parts = ['type = page'];
  if (spaces.length > 0) {
    const spList = spaces.map((s) => `"${String(s).trim().replace(/"/g, '')}"`).join(', ');
    parts.push(`space in (${spList})`);
  }
  parts.push(`(${textClause})`);
  return parts.join(' AND ');
}

function splitCommandLine(cmdStr) {
  const args = [];
  let cur = '';
  let quote = null;
  const s = String(cmdStr || '').trim();
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        args.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

/**
 * Zero-dependency stdio JSON-RPC client for calling an internal Confluence MCP server
 * (e.g., `CONFLUENCE_MCP_CMD="npx -y @atlassian/confluence-mcp"` or custom corporate MCP binary).
 */
export async function createConfluenceMcpClient({ command, args = [], env = process.env, timeoutMs = 15000 } = {}) {
  if (!command) throw new Error('Confluence MCP command is required');

  const sanitizedEnv = buildSanitizedSubprocessEnv(env, {
    allowEnvKeys: Object.keys(env || {}).filter((k) => /^(?:CONFLUENCE_|ATLASSIAN_|JIRA_|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE)/i.test(k))
  });
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: sanitizedEnv,
    windowsHide: true
  });

  let nextId = 1;
  let buffer = '';
  const pending = new Map();
  let stderrLog = '';

  const failAllPending = (err) => {
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(err);
    }
    pending.clear();
  };

  child.on('error', (err) => failAllPending(err));
  child.stderr.on('data', (chunk) => {
    stderrLog += chunk.toString('utf8');
  });

  child.stdout.on('data', (chunk) => {
    buffer += chunk.toString('utf8');
    let idx;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.id != null && pending.has(msg.id)) {
          const { resolve, reject, timer } = pending.get(msg.id);
          clearTimeout(timer);
          pending.delete(msg.id);
          if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          else resolve(msg.result);
        }
      } catch {
        // Ignore non-JSON stdout banner lines
      }
    }
  });

  child.on('exit', (code) => {
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(new Error(`Confluence MCP process exited (code=${code}): ${stderrLog.slice(0, 200)}`));
    }
    pending.clear();
  });

  const rpc = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Confluence MCP RPC '${method}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });

  await rpc('initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'cyber-core-ontology-bootstrap', version: '4.0.0' }
  });
  const listRes = await rpc('tools/list', {});
  const tools = (listRes?.tools || []).map((t) => t.name);

  const pickTool = (patterns) => tools.find((name) => patterns.some((re) => re.test(name))) || null;
  const getPageTool = pickTool([/^confluence_get_page$/i, /get[_-]?confluence[_-]?page/i, /^get[_-]?page$/i, /page.*get/i]);
  const searchTool = pickTool([/^confluence_search$/i, /search[_-]?confluence/i, /^search[_-]?pages?$/i, /cql/i]);

  return {
    tools,
    getPageTool,
    searchTool,
    async callTool(name, toolArgs) {
      const res = await rpc('tools/call', { name, arguments: toolArgs });
      const textItem = (res?.content || []).find((c) => c.type === 'text')?.text;
      if (textItem) {
        try {
          return JSON.parse(textItem);
        } catch {
          return { body: textItem };
        }
      }
      return res;
    },
    close() {
      try {
        child.stdin.end();
        child.kill();
      } catch {
        // ignore
      }
    }
  };
}

function normalizeFetchedPage(raw, fallbackMeta = {}) {
  const pageId = String(raw?.id || raw?.pageId || fallbackMeta.pageId || sha256Short(raw?.title || fallbackMeta.url || 'page'));
  const spaceKey =
    raw?.space?.key ||
    raw?.spaceKey ||
    fallbackMeta.spaceKey ||
    null;
  const pageVersion = Number(raw?.version?.number ?? raw?.pageVersion ?? raw?.version ?? 1) || 1;
  const title = String(raw?.title || fallbackMeta.title || `Confluence Page ${pageId}`);
  const rawBody =
    raw?.body?.storage?.value ||
    raw?.body?.view?.value ||
    (typeof raw?.body === 'string' ? raw.body : null) ||
    raw?.content ||
    raw?.markdown ||
    raw?.text ||
    '';
  const text = htmlOrMarkdownToStructuredText(rawBody);
  return {
    pageId,
    spaceKey,
    pageVersion,
    title,
    url: raw?.url || raw?._links?.webui || fallbackMeta.url || null,
    text,
    fetchedAt: new Date().toISOString()
  };
}

/**
 * Fetches ONLY strictly whitelisted / scoped FOSS, Cyber, and SDLC Confluence pages via:
 *   1. Custom `mcpInvoker` (for OpenCode agent bridge or deterministic tests)
 *   2. Live internal Confluence MCP stdio server (`confluenceMcpCmd` / `CONFLUENCE_MCP_CMD`)
 *   3. Local offline `confluenceMap` / `CONFLUENCE_CACHE_DIR`
 *   4. Internal Confluence REST API (`fetchConfluencePage` with PAT / Basic Auth)
 */
export async function fetchScopedConfluencePages({
  seedUrls = [],
  seedPageIds = [],
  allowedSpaces = [],
  mcpInvoker = null,
  confluenceMcpCmd = process.env.CONFLUENCE_MCP_CMD || null,
  confluenceMcpArgs = [],
  confluenceMap = {},
  fetchImpl = undefined,
  maxPages = 20,
  env = process.env
} = {}) {
  const pages = [];
  const warnings = [];
  const seenIds = new Set();
  let transportUsed = 'none';

  const pushUnique = (p) => {
    if (!p || !p.pageId || seenIds.has(p.pageId)) return;
    seenIds.add(p.pageId);
    pages.push(p);
  };

  // Extract pageIds & spaces from seed URLs
  const targetPageRefs = [];
  for (const url of seedUrls || []) {
    const parsed = parseConfluenceRef(url);
    targetPageRefs.push({ url, pageId: parsed.pageId, spaceKey: parsed.spaceKey, title: parsed.title });
  }
  for (const pid of seedPageIds || []) {
    targetPageRefs.push({ url: null, pageId: String(pid), spaceKey: null, title: null });
  }

  // Transport 1: Injected MCP invoker function (OpenCode / tests)
  if (typeof mcpInvoker === 'function') {
    transportUsed = 'confluence-mcp-invoker';
    for (const ref of targetPageRefs) {
      if (pages.length >= maxPages) break;
      try {
        const res = await mcpInvoker('confluence_get_page', {
          pageId: ref.pageId,
          url: ref.url,
          spaceKey: ref.spaceKey
        });
        if (res) pushUnique(normalizeFetchedPage(res, ref));
      } catch (err) {
        warnings.push(`Confluence MCP get_page(${ref.pageId || ref.url}) failed: ${err.message}`);
      }
    }
    if (allowedSpaces.length > 0 && pages.length < maxPages) {
      try {
        const cql = buildScopedConfluenceCql({ spaces: allowedSpaces });
        const searchRes = await mcpInvoker('confluence_search', { cql, spaces: allowedSpaces, limit: maxPages - pages.length });
        const items = Array.isArray(searchRes) ? searchRes : searchRes?.results || searchRes?.pages || [];
        for (const item of items) {
          if (pages.length >= maxPages) break;
          pushUnique(normalizeFetchedPage(item));
        }
      } catch (err) {
        warnings.push(`Confluence MCP scoped search failed: ${err.message}`);
      }
    }
    return { transportUsed, pages, warnings };
  }

  // Transport 2: Live internal Confluence MCP stdio server
  if (confluenceMcpCmd) {
    transportUsed = 'confluence-mcp-stdio';
    const parts = Array.isArray(confluenceMcpArgs) && confluenceMcpArgs.length > 0
      ? [confluenceMcpCmd, ...confluenceMcpArgs]
      : splitCommandLine(confluenceMcpCmd);
    const client = await createConfluenceMcpClient({ command: parts[0], args: parts.slice(1), env });
    try {
      if (client.getPageTool) {
        for (const ref of targetPageRefs) {
          if (pages.length >= maxPages) break;
          try {
            const res = await client.callTool(client.getPageTool, {
              pageId: ref.pageId,
              page_id: ref.pageId,
              url: ref.url
            });
            if (res) pushUnique(normalizeFetchedPage(res, ref));
          } catch (err) {
            warnings.push(`Confluence MCP ${client.getPageTool}(${ref.pageId || ref.url}) failed: ${err.message}`);
          }
        }
      }
      if (client.searchTool && allowedSpaces.length > 0 && pages.length < maxPages) {
        const cql = buildScopedConfluenceCql({ spaces: allowedSpaces });
        try {
          const searchRes = await client.callTool(client.searchTool, { cql, limit: maxPages - pages.length });
          const items = Array.isArray(searchRes) ? searchRes : searchRes?.results || searchRes?.pages || [];
          for (const item of items) {
            if (pages.length >= maxPages) break;
            if (!item.body && !item.content && item.id && client.getPageTool) {
              const full = await client.callTool(client.getPageTool, { pageId: String(item.id), page_id: String(item.id) });
              pushUnique(normalizeFetchedPage(full, item));
            } else {
              pushUnique(normalizeFetchedPage(item));
            }
          }
        } catch (err) {
          warnings.push(`Confluence MCP ${client.searchTool} failed: ${err.message}`);
        }
      }
    } finally {
      client.close();
    }
    return { transportUsed, pages, warnings };
  }

  // Transport 3: Offline confluenceMap or Direct Internal Confluence REST API
  const mapEntries = Object.entries(confluenceMap || {});
  if (mapEntries.length > 0 && targetPageRefs.length === 0) {
    transportUsed = 'confluence-offline-map';
    for (const [k, v] of mapEntries) {
      if (pages.length >= maxPages) break;
      const obj = typeof v === 'string' ? { id: k, title: k, content: v } : { id: v.id || k, ...v };
      pushUnique(normalizeFetchedPage(obj, { url: k }));
    }
    return { transportUsed, pages, warnings };
  }

  transportUsed = mapEntries.length > 0 ? 'confluence-map-or-rest' : 'confluence-rest';
  for (const ref of targetPageRefs) {
    if (pages.length >= maxPages) break;
    const key = ref.url || ref.pageId;
    if (confluenceMap?.[key] || (ref.pageId && confluenceMap?.[ref.pageId])) {
      const hit = confluenceMap[key] || confluenceMap[ref.pageId];
      const obj = typeof hit === 'string' ? { id: ref.pageId || key, title: ref.title || key, content: hit } : hit;
      pushUnique(normalizeFetchedPage(obj, ref));
      continue;
    }
    if (ref.url) {
      const fetched = await fetchConfluencePage(ref.url, {
        confluenceMap,
        ...(fetchImpl ? { fetchImpl } : {}),
        env
      });
      if (fetched.loaded) {
        const p = fetched.page || {};
        pushUnique(
          normalizeFetchedPage(
            {
              id: p.id || ref.pageId || sha256Short(ref.url),
              spaceKey: p.spaceKey || ref.spaceKey,
              version: p.version ?? ref.pageVersion ?? null,
              title: p.title || fetched.title || ref.title,
              content: p.fullText || p.excerpt || fetched.text || '',
              url: p.url || ref.url
            },
            ref
          )
        );
      } else if (fetched.warning) {
        warnings.push(fetched.warning);
      }
    }
  }

  return { transportUsed, pages, warnings };
}

function parseMarkdownTables(text) {
  const lines = String(text || '').split(/\r?\n/);
  const tables = [];
  let i = 0;
  while (i < lines.length) {
    if (/^\s*\|.+\|\s*$/.test(lines[i])) {
      const block = [];
      while (i < lines.length && /^\s*\|.+\|\s*$/.test(lines[i])) {
        block.push(lines[i].trim());
        i++;
      }
      if (block.length >= 2) {
        const splitRow = (line) =>
          line
            .replace(/^\||\|$/g, '')
            .split('|')
            .map((c) => c.trim());
        const headers = splitRow(block[0]).map((h) => h.toLowerCase());
        const startIdx = /^\s*\|[\s:-]+(?:\|[\s:-]+)*\|\s*$/.test(block[1]) ? 2 : 1;
        const rows = [];
        for (let r = startIdx; r < block.length; r++) {
          const cells = splitRow(block[r]);
          if (cells.length === 0 || cells.every((c) => !c)) continue;
          const obj = {};
          headers.forEach((h, idx) => {
            obj[h] = cells[idx] ?? '';
          });
          rows.push({ rawLine: block[r], cells, byHeader: obj });
        }
        tables.push({ headers, rows });
      }
    } else {
      i++;
    }
  }
  return tables;
}

function extractDaysNumber(str) {
  const m = String(str || '').match(/(\d+)\s*(?:calendar\s*)?(?:d|days?)\b/i) || String(str || '').match(/^\s*(\d+)\s*$/);
  return m ? Number(m[1]) : null;
}

/**
 * Deterministically extracts strictly-scoped FOSS, Cyber, and SDLC ontology overlays
 * from fetched Confluence pages, enforcing scope firewall, prompt-injection scrubbing,
 * and verbatim `exactQuote` provenance verification on any optional LLM prose candidates.
 */
export function extractScopedOntologyDraft({
  pages = [],
  allowedSpaces = [],
  region = 'HK',
  activePacks = ['GLOBAL-CORE', 'HK-HKMA'],
  ontologyVersion = '1.0.0-hk',
  repoPomParents = [],
  iqApps = [],
  llmCandidates = null
} = {}) {
  const sourcePages = [];
  const rejectedPages = [];
  const injectionWarnings = [];
  const provenanceWarnings = [];

  const slaMatrix = [];
  const seenSla = new Set();
  const approvedReplacements = [];
  const seenRep = new Set();
  const corporatePackagePrefixes = [];
  const seenPrefix = new Set();
  const cabRules = [];
  const policyChunks = [];
  const waiverRules = {
    maxDays: 90,
    jiraProject: null,
    waiverIssueType: null,
    expiryField: null,
    provenance: null
  };

  const sourceTextByPageId = new Map();

  for (const page of pages) {
    const scopeCheck = evaluateScopeBoundary({
      spaceKey: page.spaceKey,
      title: page.title,
      text: page.text,
      allowedSpaces
    });

    if (!scopeCheck.allowed) {
      rejectedPages.push({
        pageId: page.pageId,
        spaceKey: page.spaceKey || null,
        title: page.title,
        reason: scopeCheck.reason
      });
      continue;
    }

    const { sanitizedText, injectionWarnings: pageInj } = sanitizeUntrustedConfluenceText(page.text);
    for (const w of pageInj) {
      injectionWarnings.push({ pageId: page.pageId, title: page.title, ...w });
    }
    sourceTextByPageId.set(page.pageId, sanitizedText);

    sourcePages.push({
      pageId: page.pageId,
      spaceKey: page.spaceKey || null,
      pageVersion: page.pageVersion || 1,
      title: page.title,
      url: page.url || null,
      scopeDomain: scopeCheck.scopeDomain,
      matchedSignals: scopeCheck.matchedSignals,
      fetchedAt: page.fetchedAt || new Date().toISOString()
    });

    const baseProv = {
      source: 'confluence',
      pageId: page.pageId,
      spaceKey: page.spaceKey || null,
      pageVersion: page.pageVersion || 1,
      title: page.title
    };

    // 1. Parse structured Markdown/HTML tables deterministically (0 LLM tokens!)
    const tables = parseMarkdownTables(sanitizedText);
    for (const tbl of tables) {
      const hJoined = tbl.headers.join(' ');

      // 1A. SLA Table detection: (tier?, severity, maxDays/sla, control?)
      if (/(severity|criticality)/i.test(hJoined) && /(sla|days|target|remediation\s*window)/i.test(hJoined)) {
        for (const row of tbl.rows) {
          const sevCell = Object.entries(row.byHeader).find(([k]) => /severity|criticality/.test(k))?.[1] || '';
          const slaCell = Object.entries(row.byHeader).find(([k]) => /sla|days|target|window/.test(k))?.[1] || '';
          const tierCell = Object.entries(row.byHeader).find(([k]) => /tier|criticality\s*tier|operation/.test(k))?.[1] || '';
          const ctrlCell = Object.entries(row.byHeader).find(([k]) => /control|hkma|reg|ref|policy/.test(k))?.[1] || '';

          const sevMatch = sevCell.toUpperCase().match(/\b(CRITICAL|HIGH|MEDIUM|LOW)\b/);
          const maxDays = extractDaysNumber(slaCell);
          if (!sevMatch || !maxDays) continue;

          const tierMatch = tierCell.match(/\b([1-3])\b/);
          const tier = tierMatch ? Number(tierMatch[1]) : /tier[\s-]*1|fps|rtgs|core/i.test(tierCell) ? 1 : 2;
          const key = `${tier}:${sevMatch[1]}`;
          if (seenSla.has(key)) continue;
          seenSla.add(key);

          slaMatrix.push({
            tier,
            severity: sevMatch[1],
            maxDays,
            controlRef: ctrlCell || (region === 'HK' ? 'HKMA-TM-C-1-CRAF' : 'GLOBAL-NIST-SSDF-RV.1'),
            provenance: { ...baseProv, exactQuote: row.rawLine }
          });
        }
      }

      // 1B. Approved Replacement Library Table detection: (deprecated/sunset/eol -> approved/replacement)
      if (/(deprecated|sunset|eol|banned|vulnerable|legacy)/i.test(hJoined) && /(approved|replacement|recommended|standard|target)/i.test(hJoined)) {
        for (const row of tbl.rows) {
          const depCell = Object.entries(row.byHeader).find(([k]) => /deprecated|sunset|eol|banned|vulnerable|legacy/.test(k))?.[1] || '';
          const appCell = Object.entries(row.byHeader).find(([k]) => /approved|replacement|recommended|standard|target/.test(k))?.[1] || '';
          const noteCell = Object.entries(row.byHeader).find(([k]) => /note|reason|ecosystem|comment/.test(k))?.[1] || '';
          const cleanDep = depCell.replace(/[`*]/g, '').trim();
          const cleanApp = appCell.replace(/[`*]/g, '').trim();
          if (!cleanDep || !cleanApp || cleanDep.toLowerCase() === cleanApp.toLowerCase()) continue;
          const key = `${cleanDep.toLowerCase()}->${cleanApp.toLowerCase()}`;
          if (seenRep.has(key)) continue;
          seenRep.add(key);
          approvedReplacements.push({
            deprecatedPkg: cleanDep,
            approvedPkg: cleanApp,
            notes: noteCell || 'Bootstrapped from whitelisted SDLC Confluence catalog',
            provenance: { ...baseProv, exactQuote: row.rawLine }
          });
        }
      }

      // 1C. Corporate Parent BOM Prefix Table detection
      if (/(parent|bom|group|prefix|namespace)/i.test(hJoined) && /(owner|team|platform|squad|repo)/i.test(hJoined)) {
        for (const row of tbl.rows) {
          const pfxCell = Object.entries(row.byHeader).find(([k]) => /parent|bom|group|prefix|namespace/.test(k))?.[1] || '';
          const teamCell = Object.entries(row.byHeader).find(([k]) => /owner|team|platform|squad/.test(k))?.[1] || '';
          const cleanPfx = pfxCell.replace(/[`*]/g, '').trim();
          if (!cleanPfx || !/[.:/@]/.test(cleanPfx)) continue;
          const key = cleanPfx.toLowerCase();
          if (seenPrefix.has(key)) continue;
          seenPrefix.add(key);
          corporatePackagePrefixes.push({
            prefix: cleanPfx,
            ownerTeam: teamCell || 'Platform-Engineering',
            provenance: { ...baseProv, exactQuote: row.rawLine }
          });
        }
      }
    }

    // 2. Deterministic prose pattern extraction (SLAs, Waivers, CAB, Corporate Prefixes)
    for (const rawLine of sanitizedText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('|')) continue;

      // SLA sentence match (e.g. "Tier-1 Critical CVEs must be patched within 7 calendar days")
      const slaSent = line.match(
        /(?:tier[\s-]*([1-3])[^.\n]{0,40})?\b(CRITICAL|HIGH|MEDIUM|LOW)\b[^.\n]{0,60}?(?:within|<=|max(?:imum)?|sla(?:\s*of)?)\s*(\d+)\s*(?:calendar\s*)?days?/i
      );
      if (slaSent) {
        const tier = slaSent[1] ? Number(slaSent[1]) : /tier[\s-]*1|fps|rtgs/i.test(line) ? 1 : 2;
        const sev = slaSent[2].toUpperCase();
        const days = Number(slaSent[3]);
        const key = `${tier}:${sev}`;
        if (!seenSla.has(key) && days > 0 && days <= 365) {
          seenSla.add(key);
          slaMatrix.push({
            tier,
            severity: sev,
            maxDays: days,
            controlRef: /hkma|c-raf|tm-g-1|or-2/i.test(line) ? 'HKMA-TM-C-1-CRAF' : 'GLOBAL-NIST-SSDF-RV.1',
            provenance: { ...baseProv, exactQuote: line.slice(0, 240) }
          });
        }
      }

      // Waiver max days + Jira project + issue type + custom field
      if (/waiver|risk\s+acceptance|security\s+exception/i.test(line)) {
        const maxM = line.match(/(?:max(?:imum)?|exceeding|up\s+to|cap(?:ped)?\s+at)\s*(\d+)\s*(?:calendar\s*)?days?/i);
        if (maxM) {
          waiverRules.maxDays = Number(maxM[1]);
          waiverRules.provenance = { ...baseProv, exactQuote: line.slice(0, 240) };
        }
        const projM = line.match(/jira\s+project\s*[:=]\s*[`"']?([A-Z][A-Z0-9_]{1,15})[`"']?/i);
        if (projM) waiverRules.jiraProject = projM[1].toUpperCase();
        const typeM = line.match(/(?:issue\s*type|waiver\s*type)\s*[:=]\s*[`"']?([^`"',;\n]{3,40})[`"']?/i);
        if (typeM) waiverRules.waiverIssueType = typeM[1].trim();
        const cfM = line.match(/\b(customfield_\d+)\b/i);
        if (cfM) waiverRules.expiryField = cfM[1];
      }

      // Jira project standalone line
      if (!waiverRules.jiraProject) {
        const jp = line.match(/jira\s+(?:security\s+)?project\s*[:=]\s*[`"']?([A-Z][A-Z0-9_]{1,15})[`"']?/i);
        if (jp) waiverRules.jiraProject = jp[1].toUpperCase();
      }

      // CAB / SoD directives
      if (/\b(cab\b|change\s+freeze|blackout|segregation\s+of\s+duties|author\s*!==?\s*approver|four[\s-]?eyes)\b/i.test(line)) {
        if (cabRules.length < 15) {
          cabRules.push({
            rule: line.replace(/^[-*]\s*/, '').slice(0, 240),
            provenance: { ...baseProv, exactQuote: line.slice(0, 240) }
          });
        }
      }

      // Corporate Parent BOM prefix line
      if (/corporate\s+(?:parent|bom|namespace|prefix)/i.test(line)) {
        const prefM = line.match(/[`"']?([a-z0-9._-]+:[a-z0-9.*_-]*|@[a-z0-9._-]+\/?)[`"']?/i);
        if (prefM && !seenPrefix.has(prefM[1].toLowerCase())) {
          seenPrefix.add(prefM[1].toLowerCase());
          corporatePackagePrefixes.push({
            prefix: prefM[1],
            ownerTeam: 'Platform-Engineering',
            provenance: { ...baseProv, exactQuote: line.slice(0, 240) }
          });
        }
      }
    }

    // 3. Chunk verified FOSS/Cyber/SDLC policy content into compact FTS5 chunks (<= 900 chars each)
    const sections = sanitizedText.split(/\n(?=#{1,4}\s+)/).filter((s) => s.trim().length >= 30);
    let idx = 0;
    for (const sec of sections.slice(0, 12)) {
      const secLines = sec.trim().split(/\r?\n/);
      const heading = secLines[0].replace(/^#{1,6}\s+/, '').trim().slice(0, 120);
      const body = sec.trim().slice(0, 900);
      policyChunks.push({
        docId: `policy:conf:${page.pageId}:sec-${++idx}`,
        pageId: page.pageId,
        jurisdiction: region,
        title: `${page.title} — ${heading}`,
        content: body,
        provenance: { ...baseProv, section: heading }
      });
    }
  }

  // 4. Deterministic Git/POM corporate parent prefix enrichment (0 LLM tokens!)
  for (const parentCoord of repoPomParents || []) {
    const groupPrefix = String(parentCoord.groupId || parentCoord.prefix || '').trim();
    if (!groupPrefix) continue;
    const norm = groupPrefix.endsWith(':') ? groupPrefix : `${groupPrefix}:`;
    if (!seenPrefix.has(norm.toLowerCase())) {
      seenPrefix.add(norm.toLowerCase());
      corporatePackagePrefixes.push({
        prefix: norm,
        ownerTeam: parentCoord.ownerTeam || 'Platform-Engineering',
        provenance: { source: 'github-pom-scan', reposMatched: parentCoord.reposMatched || 1 }
      });
    }
  }

  // 5. Merge optional OpenCode LLM prose candidates ONLY if verifiable `exactQuote` passes provenance check!
  if (llmCandidates && typeof llmCandidates === 'object') {
    const verifyCandidate = (cand, kind) => {
      const pid = cand?.provenance?.pageId ? String(cand.provenance.pageId) : null;
      const quote = cand?.provenance?.exactQuote || '';
      const srcText = pid ? sourceTextByPageId.get(pid) : null;
      if (!srcText || !verifyQuoteProvenance(srcText, quote)) {
        provenanceWarnings.push({
          kind,
          reason: `Rejected unverified LLM candidate (${kind}): exactQuote not found verbatim in whitelisted Confluence page ${pid || 'unknown'}.`,
          candidate: cand
        });
        return false;
      }
      return true;
    };

    for (const cand of llmCandidates.slaMatrix || []) {
      if (!verifyCandidate(cand, 'slaMatrix')) continue;
      const key = `${cand.tier || 2}:${String(cand.severity || '').toUpperCase()}`;
      if (!seenSla.has(key)) {
        seenSla.add(key);
        slaMatrix.push(cand);
      }
    }
    for (const cand of llmCandidates.approvedReplacements || []) {
      if (!verifyCandidate(cand, 'approvedReplacements')) continue;
      const key = `${String(cand.deprecatedPkg).toLowerCase()}->${String(cand.approvedPkg).toLowerCase()}`;
      if (!seenRep.has(key)) {
        seenRep.add(key);
        approvedReplacements.push(cand);
      }
    }
    for (const cand of llmCandidates.corporatePackagePrefixes || []) {
      if (!verifyCandidate(cand, 'corporatePackagePrefixes')) continue;
      const key = String(cand.prefix || '').toLowerCase();
      if (key && !seenPrefix.has(key)) {
        seenPrefix.add(key);
        corporatePackagePrefixes.push(cand);
      }
    }
    for (const cand of llmCandidates.cabRules || []) {
      if (!verifyCandidate(cand, 'cabRules')) continue;
      const ruleText = String(cand.rule || '').trim();
      if (ruleText && !cabRules.some((r) => r.rule === ruleText) && cabRules.length < 25) {
        cabRules.push({
          rule: ruleText.slice(0, 240),
          provenance: cand.provenance
        });
      }
    }
  }

  return {
    ontologyVersion,
    region,
    scopeDomains: ALLOWED_SCOPE_DOMAINS,
    activePacks,
    certified: false,
    generatedAt: new Date().toISOString(),
    sourcePages,
    rejectedPages,
    slaMatrix,
    approvedReplacements,
    corporatePackagePrefixes,
    waiverRules,
    cabRules,
    iqApplicationsBootstrapped: (iqApps || []).length,
    policyChunks,
    auditSummary: {
      pagesAccepted: sourcePages.length,
      pagesRejectedOutOfScope: rejectedPages.length,
      injectionWarningsCount: injectionWarnings.length,
      provenanceRejectionsCount: provenanceWarnings.length,
      injectionWarnings,
      provenanceWarnings
    }
  };
}

/**
 * Renders a crisp, GFM-valid human certification review report (`ONTOLOGY_BOOTSTRAP_REVIEW.md`)
 * saved right alongside the mounted SQLite DB file in `<ontologyDir>/`.
 */
export function renderOntologyBootstrapReviewMarkdown(draft) {
  const lines = [
    '# Operational Cyber Ontology — Bootstrap Review & Certification Checklist',
    '',
    `- **Target Version:** \`${draft.ontologyVersion}\``,
    `- **Region / Active Regulatory Packs:** \`${draft.region}\` (\`${(draft.activePacks || []).join('`, `')}\`)`,
    `- **Strict Scope Boundary:** \`${(draft.scopeDomains || ALLOWED_SCOPE_DOMAINS).join('`, `')}\` ONLY`,
    `- **Status:** \`${draft.certified ? 'CERTIFIED' : 'DRAFT_PENDING_REVIEW'}\``,
    `- **Whitelisted Confluence Pages Accepted:** ${draft.auditSummary?.pagesAccepted ?? 0} | **Rejected (Out-of-Scope):** ${draft.auditSummary?.pagesRejectedOutOfScope ?? 0} | **Prompt-Injection Strips:** ${draft.auditSummary?.injectionWarningsCount ?? 0} | **Unverified Quote Rejections:** ${draft.auditSummary?.provenanceRejectionsCount ?? 0}`,
    '',
    '## 1. Whitelisted Source Pages (FOSS / Cyber / SDLC Scope Verified)',
    '',
    '| Page ID | Space | Version | Scope | Title |',
    '| :--- | :--- | :---: | :---: | :--- |'
  ];

  if ((draft.sourcePages || []).length === 0) {
    lines.push('| *(none)* | - | - | - | No whitelisted Confluence pages fetched |');
  } else {
    for (const p of draft.sourcePages) {
      lines.push(`| \`${p.pageId}\` | \`${p.spaceKey || 'n/a'}\` | v${p.pageVersion} | \`${p.scopeDomain}\` | ${String(p.title || '').replace(/\|/g, '/')} |`);
    }
  }

  lines.push('', '## 2. Extracted Patch & Vulnerability SLAs (`slaMatrix`)', '', '| Tier | Severity | Max Days | Control Ref | Source Page & Verbatim Citation |', '| :---: | :---: | :---: | :--- | :--- |');
  if ((draft.slaMatrix || []).length === 0) {
    lines.push('| - | - | - | - | Using default HK-HKMA / GLOBAL-CORE pack SLAs |');
  } else {
    for (const s of draft.slaMatrix) {
      const cite = `page:${s.provenance?.pageId || 'n/a'} v${s.provenance?.pageVersion || 1} — ${String(s.provenance?.exactQuote || '').replace(/\|/g, '/').slice(0, 90)}`;
      lines.push(`| Tier-${s.tier} | **${s.severity}** | ${s.maxDays}d | \`${s.controlRef}\` | ${cite} |`);
    }
  }

  lines.push(
    '',
    '## 3. Candidate Track E Replacement Library Guidance Hints (`approvedReplacements` — Non-Authoritative SOP Hints)',
    '',
    '> **Golden-Source Rule:** Confluence replacement tables are treated strictly as **SOP guidance hints** because wiki pages can become stale. At remediation time, **Internal Nexus is the authoritative Golden Source of Truth** — any Confluence hint that is quarantined or missing in Nexus is automatically rejected and flagged.',
    '',
    '| Deprecated / Sunset Library | Candidate Replacement Hint (Verified Live vs. Nexus) | Notes | Source Page |',
    '| :--- | :--- | :--- | :--- |'
  );
  if ((draft.approvedReplacements || []).length === 0) {
    lines.push('| *(none extracted)* | - | - | - |');
  } else {
    for (const r of draft.approvedReplacements) {
      lines.push(`| \`${r.deprecatedPkg}\` | \`${r.approvedPkg}\` | ${String(r.notes || '').replace(/\|/g, '/')} | page:\`${r.provenance?.pageId || 'n/a'}\` v${r.provenance?.pageVersion || 1} |`);
    }
  }

  lines.push('', '## 4. Corporate Parent BOM Prefixes (`corporatePackagePrefixes`)', '', '| Corporate Prefix | Owner Team | Provenance |', '| :--- | :--- | :--- |');
  if ((draft.corporatePackagePrefixes || []).length === 0) {
    lines.push('| *(none extracted)* | - | - |');
  } else {
    for (const c of draft.corporatePackagePrefixes) {
      lines.push(`| \`${c.prefix}\` | ${c.ownerTeam || 'Platform-Engineering'} | \`${c.provenance?.source || 'confluence'}\` |`);
    }
  }

  lines.push(
    '',
    '## 5. Waiver & CAB Governance Rules',
    '',
    `- **Max Waiver Duration:** ${draft.waiverRules?.maxDays ?? 90} days`,
    `- **Jira Security Project:** \`${draft.waiverRules?.jiraProject || 'not-extracted'}\``,
    `- **Waiver Issue Type:** \`${draft.waiverRules?.waiverIssueType || 'Security Exception'}\``,
    `- **Waiver Expiry Field:** \`${draft.waiverRules?.expiryField || 'default'}\``
  );

  if ((draft.rejectedPages || []).length > 0) {
    lines.push('', '## 6. Out-of-Scope Pages Blocked by Scope Firewall', '', '| Page ID | Space | Reason |', '| :--- | :--- | :--- |');
    for (const rp of draft.rejectedPages) {
      lines.push(`| \`${rp.pageId}\` | \`${rp.spaceKey || 'n/a'}\` | ${String(rp.reason || '').replace(/\|/g, '/')} |`);
    }
  }

  lines.push(
    '',
    '## 7. How to Certify & Persist Alongside SQLite DB',
    '',
    'Review the extracted rules above, edit `ontology-bootstrap-draft.json` if needed, and certify:',
    '',
    '```bash',
    'node packages/cyber-core-harness/cli.mjs ontology certify --db-path /mnt/hk-cyber-data/cyber-ledger.sqlite',
    '```',
    ''
  );

  return lines.join('\n');
}

/**
 * End-to-End Automated Scoped Ontology Bootstrapper:
 *   1. Discovers whitelisted Confluence seed URLs / spaces from `Agent.md` + CLI args
 *   2. Fetches ONLY scoped FOSS / Cyber / SDLC pages via Confluence MCP (or REST / offline map)
 *   3. Extracts deterministic + provenance-verified ontology overlay draft
 *   4. Persists `ontology-bootstrap-draft.json` + `ONTOLOGY_BOOTSTRAP_REVIEW.md` in `<dirname(dbPath)>/ontology/`
 *   5. Optionally auto-certifies ONLY when `--auto-certify` is explicitly set AND zero security/provenance warnings occurred.
 */
export async function runOntologyBootstrap({
  ledger,
  ontologyDir,
  agentMdPath = null,
  repoDir = null,
  seedUrls = [],
  seedPageIds = [],
  allowedSpaces = [],
  region = null,
  activePacks = null,
  ontologyVersion = null,
  mcpInvoker = null,
  confluenceMcpCmd = process.env.CONFLUENCE_MCP_CMD || null,
  confluenceMcpArgs = [],
  confluenceMap = {},
  fetchImpl = undefined,
  repoPomParents = [],
  iqApps = [],
  llmCandidates = null,
  proseReasonerCallback = null,
  autoCertify = false,
  certifiedBy = 'automated-scoped-bootstrap',
  env = process.env
} = {}) {
  const effectiveOntologyDir = ontologyDir || ledger?.ontologyDir;
  if (!effectiveOntologyDir) {
    throw new Error('ontologyDir (or an open ledger) is required so ontology files persist alongside the SQLite DB.');
  }
  fs.mkdirSync(effectiveOntologyDir, { recursive: true });

  // Merge whitelisted Confluence seeds & region/packs from Agent.md when provided
  const mergedUrls = new Set(seedUrls || []);
  const mergedSpaces = new Set(allowedSpaces || []);
  let detectedRegion = region || null;
  let detectedPacks = Array.isArray(activePacks) && activePacks.length > 0 ? activePacks : null;

  const agentFiles = [];
  if (agentMdPath && fs.existsSync(agentMdPath)) {
    agentFiles.push({ content: fs.readFileSync(agentMdPath, 'utf8') });
  } else if (repoDir && fs.existsSync(repoDir)) {
    agentFiles.push(...discoverAgentContextFiles(repoDir, { includeGlobal: true, env }));
  }

  for (const af of agentFiles) {
    const dirs = extractAgentDirectives(af.content);
    for (const u of dirs.confluenceUrls || []) mergedUrls.add(u);
    for (const s of dirs.confluenceOntologySpaces || []) mergedSpaces.add(s);
    if (!detectedRegion && dirs.region) detectedRegion = dirs.region;
    if (!detectedPacks && dirs.regulatoryPacks?.length > 0) detectedPacks = dirs.regulatoryPacks;
  }

  const finalRegion = detectedRegion || 'HK';
  const finalPacks = detectedPacks || (finalRegion === 'HK' ? ['GLOBAL-CORE', 'HK-HKMA'] : ['GLOBAL-CORE']);
  const finalVersion = ontologyVersion || `1.0.0-${finalRegion.toLowerCase()}`;

  const fetched = await fetchScopedConfluencePages({
    seedUrls: Array.from(mergedUrls),
    seedPageIds,
    allowedSpaces: Array.from(mergedSpaces),
    mcpInvoker,
    confluenceMcpCmd,
    confluenceMcpArgs,
    confluenceMap,
    fetchImpl,
    env
  });

  let draft = extractScopedOntologyDraft({
    pages: fetched.pages,
    allowedSpaces: Array.from(mergedSpaces),
    region: finalRegion,
    activePacks: finalPacks,
    ontologyVersion: finalVersion,
    repoPomParents,
    iqApps,
    llmCandidates
  });

  // Wave 4 (C->I #6): Bounded Confluence Prose Reasoner — runs ONLY on sanitized, scope-approved
  // pages where deterministic table/regex extraction yielded sparse records, gated by verifyQuoteProvenance()!
  let proseReasonerResult = null;
  if (typeof proseReasonerCallback === 'function' && (draft.sourcePages || []).length > 0) {
    const countByPage = new Map();
    const bump = (pid) => {
      if (!pid) return;
      countByPage.set(String(pid), (countByPage.get(String(pid)) || 0) + 1);
    };
    for (const s of draft.slaMatrix || []) bump(s.provenance?.pageId);
    for (const r of draft.approvedReplacements || []) bump(r.provenance?.pageId);
    for (const c of draft.cabRules || []) bump(c.provenance?.pageId);

    const acceptedIds = new Set((draft.sourcePages || []).map((p) => String(p.pageId)));
    const sparsePages = (fetched.pages || [])
      .filter((p) => acceptedIds.has(String(p.pageId)) && (countByPage.get(String(p.pageId)) || 0) < 2)
      .map((p) => {
        const sanitized = sanitizeUntrustedConfluenceText(p.text || p.body || '').sanitizedText;
        return { pageId: String(p.pageId), title: p.title || '', spaceKey: p.spaceKey || '', sanitizedText: sanitized };
      })
      .filter((p) => p.sanitizedText.length >= 80)
      .slice(0, 6);

    if (sparsePages.length > 0) {
      const modelRouting = selectModelForTask({ component: 'confluence_prose_reasoning' });
      const compactPromptDigest = [
        `[CONFLUENCE PROSE ONTOLOGY EXTRACTOR — STATIC PREFIX]`,
        `Role: Tier-1 compliance prose extractor mining sparse FOSS/Cyber/SDLC Confluence pages into typed ontology rules.`,
        `Hard Provenance Sensor: Every candidate in slaMatrix, approvedReplacements, corporatePackagePrefixes, or cabRules MUST include provenance: { pageId, exactQuote } copied VERBATIM from the sanitized pages below. Unverified quotes are rejected.`,
        `Golden Source Note: Confluence replacements are non-authoritative SOP hints (verified against Internal Nexus at runtime).`,
        `Output Contract: Return strict JSON { "slaMatrix": [...], "approvedReplacements": [...], "corporatePackagePrefixes": [...], "cabRules": [{ "rule": "...", "provenance": { "pageId": "...", "exactQuote": "..." } }] }.`,
        `--- VOLATILE SANITIZED SPARSE PAGES (${sparsePages.length}) ---`,
        ...sparsePages.map(
          (p) => `### Page ${p.pageId} (${p.spaceKey}): ${p.title}\n${p.sanitizedText.slice(0, 1800)}`
        )
      ].join('\n');

      const prosePacket = {
        schemaVersion: '1.0',
        region: finalRegion,
        sparsePages: sparsePages.map((p) => ({ pageId: p.pageId, title: p.title, spaceKey: p.spaceKey })),
        compactPromptDigest
      };

      const t0 = Date.now();
      const extracted = await proseReasonerCallback(prosePacket, { modelRouting });
      const latencyMs = Date.now() - t0;

      const mergedCandidates = {
        slaMatrix: [...(llmCandidates?.slaMatrix || []), ...(extracted?.slaMatrix || [])],
        approvedReplacements: [...(llmCandidates?.approvedReplacements || []), ...(extracted?.approvedReplacements || [])],
        corporatePackagePrefixes: [...(llmCandidates?.corporatePackagePrefixes || []), ...(extracted?.corporatePackagePrefixes || [])],
        cabRules: [...(llmCandidates?.cabRules || []), ...(extracted?.cabRules || [])]
      };

      draft = extractScopedOntologyDraft({
        pages: fetched.pages,
        allowedSpaces: Array.from(mergedSpaces),
        region: finalRegion,
        activePacks: finalPacks,
        ontologyVersion: finalVersion,
        repoPomParents,
        iqApps,
        llmCandidates: mergedCandidates
      });

      proseReasonerResult = {
        invoked: true,
        sparsePagesCount: sparsePages.length,
        modelRouting,
        provenanceRejections: draft.auditSummary?.provenanceRejectionsCount || 0
      };

      if (ledger && typeof ledger.recordLlmInvocation === 'function') {
        try {
          ledger.recordLlmInvocation({
            component: 'confluence_prose_reasoning',
            modelTier: modelRouting.tier,
            modelName: modelRouting.model,
            promptTokens: extracted?.usage?.promptTokens ?? estimateTokensFromText(compactPromptDigest),
            cachedTokens: extracted?.usage?.cachedTokens ?? 0,
            completionTokens: extracted?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(extracted || {})),
            latencyMs,
            succeeded: true,
            outcomeCode: proseReasonerResult.provenanceRejections > 0 ? 'PROVENANCE_FILTERED' : 'PROSE_EXTRACTED'
          });
        } catch {
          // non-fatal
        }
      }
    }
  }

  draft.transportUsed = fetched.transportUsed;
  draft.fetchWarnings = fetched.warnings;
  if (proseReasonerResult) draft.proseReasoner = proseReasonerResult;

  const draftPath = path.join(effectiveOntologyDir, 'ontology-bootstrap-draft.json');
  const reviewMdPath = path.join(effectiveOntologyDir, 'ONTOLOGY_BOOTSTRAP_REVIEW.md');
  atomicWriteFileSync(draftPath, JSON.stringify(draft, null, 2) + '\n');
  atomicWriteFileSync(reviewMdPath, renderOntologyBootstrapReviewMarkdown(draft));

  let certification = null;
  const canAutoCertify =
    Boolean(autoCertify) &&
    draft.sourcePages.length > 0 &&
    draft.auditSummary.injectionWarningsCount === 0 &&
    draft.auditSummary.provenanceRejectionsCount === 0;

  if (canAutoCertify) {
    certification = persistCertifiedOntology(ledger?.db || null, effectiveOntologyDir, draft, { certifiedBy });
    draft.certified = true;
    atomicWriteFileSync(reviewMdPath, renderOntologyBootstrapReviewMarkdown(draft));
  }

  return {
    status: certification ? 'CERTIFIED' : 'DRAFT_PENDING_REVIEW',
    transportUsed: fetched.transportUsed,
    ontologyDir: effectiveOntologyDir,
    draftPath,
    reviewMdPath,
    certifiedPath: certification?.certifiedPath || null,
    autoCertifyBlockedReason:
      autoCertify && !canAutoCertify
        ? 'Auto-certify paused for human review due to prompt-injection/provenance warnings or 0 accepted Confluence pages.'
        : null,
    draft,
    certification
  };
}

/**
 * Certifies a reviewed draft (`ontology-bootstrap-draft.json`) into `<ontologyDir>/ontology-certified.json`
 * and compiles it into SQLite.
 */
export function certifyOntologyDraft({
  ledger,
  ontologyDir = null,
  draftPath = null,
  certifiedBy = 'architect',
  gitCommit = null
} = {}) {
  const effectiveDir = ontologyDir || ledger?.ontologyDir;
  if (!effectiveDir) throw new Error('ontologyDir (or open ledger) is required');
  const resolvedDraft = draftPath ? path.resolve(draftPath) : path.join(effectiveDir, 'ontology-bootstrap-draft.json');
  if (!fs.existsSync(resolvedDraft)) {
    throw new Error(`Ontology draft file not found: ${resolvedDraft}`);
  }
  const draft = JSON.parse(fs.readFileSync(resolvedDraft, 'utf8'));
  return persistCertifiedOntology(ledger?.db || null, effectiveDir, draft, { certifiedBy, gitCommit });
}

/**
 * Lightweight Confluence page-version drift check (`< 500ms`, 0 LLM tokens):
 * compares stored `pageVersion` of whitelisted seed pages in `ontology-certified.json` against live Confluence
 * and persists `<ontologyDir>/drift-status.json`.
 */
export async function checkOntologyDrift({
  ledger,
  ontologyDir = null,
  mcpInvoker = null,
  confluenceMcpCmd = process.env.CONFLUENCE_MCP_CMD || null,
  confluenceMcpArgs = [],
  confluenceMap = {},
  fetchImpl = undefined,
  env = process.env
} = {}) {
  const effectiveDir = ontologyDir || ledger?.ontologyDir;
  const certified = getCertifiedOverlay(ledger?.db || null, effectiveDir);
  if (!certified) {
    return {
      status: 'NOT_CERTIFIED',
      driftDetected: false,
      checkedAt: new Date().toISOString(),
      pages: []
    };
  }

  const seedPages = certified.sourcePages || [];
  const fetched = await fetchScopedConfluencePages({
    seedUrls: seedPages.map((p) => p.url).filter(Boolean),
    seedPageIds: seedPages.filter((p) => !p.url).map((p) => p.pageId),
    mcpInvoker,
    confluenceMcpCmd,
    confluenceMcpArgs,
    confluenceMap,
    fetchImpl,
    maxPages: Math.max(seedPages.length, 10),
    env
  });

  const liveById = new Map(fetched.pages.map((p) => [String(p.pageId), p]));
  const comparisons = seedPages.map((sp) => {
    const live = liveById.get(String(sp.pageId));
    const certifiedVer = Number(sp.pageVersion || 1);
    const liveVer = live ? Number(live.pageVersion || 1) : null;
    const drifted = liveVer != null && liveVer > certifiedVer;
    return {
      pageId: sp.pageId,
      spaceKey: sp.spaceKey || null,
      title: sp.title,
      certifiedVersion: certifiedVer,
      liveVersion: liveVer,
      status: liveVer == null ? 'UNREACHABLE' : drifted ? 'DRIFT_DETECTED' : 'UP_TO_DATE'
    };
  });

  const driftDetected = comparisons.some((c) => c.status === 'DRIFT_DETECTED');
  const result = {
    status: driftDetected ? 'DRIFT_DETECTED' : 'UP_TO_DATE',
    driftDetected,
    ontologyVersion: certified.ontologyVersion || null,
    checkedAt: new Date().toISOString(),
    driftedPages: comparisons.filter((c) => c.status === 'DRIFT_DETECTED'),
    pages: comparisons
  };

  if (effectiveDir) {
    fs.mkdirSync(effectiveDir, { recursive: true });
    atomicWriteFileSync(path.join(effectiveDir, 'drift-status.json'), JSON.stringify(result, null, 2) + '\n');
  }

  return result;
}
