#!/usr/bin/env node
/**
 * Zero-dependency Model Context Protocol (MCP) stdio server (JSON-RPC 2.0)
 * Exposes all 8 polyglot `foss_*` tools natively to:
 *   - VS Code GitHub Copilot (via `.vscode/mcp.json` or global `Code/User/mcp.json`)
 *   - OpenCode v1.19.x / v2.x (via `mcp` config)
 *   - Cursor, Claude Desktop, Windsurf, or any MCP-compatible coding agent
 *
 * Supports both newline-delimited JSON-RPC (MCP 2025+) and Content-Length framed messages.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  FOSS_TOOL_SCHEMAS,
  executeFossTool,
  filterToolsForRole,
  getDeferredMcpTools,
  isActionPermittedForRole,
  isProprietaryCoreAction,
  searchDeferredFossTools
} from './lib/tool-dispatcher.mjs';

const SERVER_INFO = {
  name: 'foss-remediator-mcp',
  version: '6.0.0'
};

const PRETTY_JSON = process.env.FOSS_PRETTY_JSON === '1';
const MAX_INLINE_BYTES = Math.max(4096, Number(process.env.FOSS_MCP_MAX_BYTES || 24576));
const MCP_ROLE = String(process.env.FOSS_MCP_ROLE || 'all').trim().toLowerCase();
const CORE_EXPOSURE = String(process.env.CYBER_CORE_EXPOSURE || 'core').trim().toLowerCase();
const DEFERRED_TOOLS_MODE = process.env.FOSS_MCP_DEFERRED_TOOLS === '1';
const IS_THIN_SKILL_EXPOSURE =
  CORE_EXPOSURE === 'thin-skill' || MCP_ROLE === 'thin-skill' || MCP_ROLE === 'thin-reader';
const ACTIVE_TOOLS = filterToolsForRole(FOSS_TOOL_SCHEMAS, MCP_ROLE, { exposure: CORE_EXPOSURE });
const ACTIVE_TOOL_NAMES = new Set(ACTIVE_TOOLS.map((t) => t.name));
const LISTED_TOOLS = DEFERRED_TOOLS_MODE
  ? getDeferredMcpTools(MCP_ROLE, { exposure: CORE_EXPOSURE })
  : ACTIVE_TOOLS;

function serializeToolOutput(result, { toolName = 'tool', workspaceDir = process.cwd() } = {}) {
  const serialized = PRETTY_JSON ? JSON.stringify(result, null, 2) : JSON.stringify(result);
  const bytes = Buffer.byteLength(serialized, 'utf8');
  if (bytes <= MAX_INLINE_BYTES) {
    const isPlainObj = result !== null && typeof result === 'object' && !Array.isArray(result);
    return {
      text: serialized,
      spilled: false,
      structuredContent: isPlainObj ? result : { value: result }
    };
  }

  // Pointer-over-Payload 24 KB spill guard: persist full payload to disk and return bounded summary!
  const spillDir = path.join(path.resolve(workspaceDir), '.foss-remediator', 'tool-spill');
  try {
    fs.mkdirSync(spillDir, { recursive: true });
    const safeName = String(toolName || 'tool').replace(/[^a-zA-Z0-9_-]/g, '_');
    const spillPath = path.join(spillDir, `${safeName}-${Date.now()}.json`);
    fs.writeFileSync(spillPath, serialized, 'utf8');
    const summaryKeys = result && typeof result === 'object' && !Array.isArray(result) ? Object.keys(result).slice(0, 20) : [];
    // Preserve compact top-level scalar metadata (e.g. snapshotDate, totalApps, status) right on the pointer
    // so callers & agents get instant header facts while heavy arrays remain spilled to disk!
    const scalarMeta = {};
    if (result && typeof result === 'object' && !Array.isArray(result)) {
      let kept = 0;
      for (const [k, v] of Object.entries(result)) {
        if (kept >= 12) break;
        if (k === 'spilledToDisk' || k === 'spillPath' || k === 'originalBytes' || k === 'maxInlineBytes' || k === 'summaryKeys' || k === 'preview') continue;
        if (typeof v === 'number' || typeof v === 'boolean' || (typeof v === 'string' && v.length <= 160)) {
          scalarMeta[k] = v;
          kept += 1;
        }
      }
    }
    const pointer = {
      ...scalarMeta,
      spilledToDisk: true,
      spillPath,
      originalBytes: bytes,
      maxInlineBytes: MAX_INLINE_BYTES,
      summaryKeys,
      preview: serialized.slice(0, 1200)
    };
    return {
      text: JSON.stringify(pointer),
      spilled: true,
      structuredContent: pointer
    };
  } catch {
    return {
      text: serialized.slice(0, MAX_INLINE_BYTES),
      spilled: false,
      structuredContent: { truncated: true }
    };
  }
}

let useContentLength = false;

function writeMessage(msg) {
  const payload = JSON.stringify(msg);
  if (useContentLength) {
    const bytes = Buffer.byteLength(payload, 'utf8');
    process.stdout.write(`Content-Length: ${bytes}\r\n\r\n${payload}`);
  } else {
    process.stdout.write(payload + '\n');
  }
}

async function handleRequest(req) {
  const { id, method, params } = req || {};
  if (!method) return;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return;
  }

  if (method === 'initialize') {
    writeMessage({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion || '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO
      }
    });
    return;
  }

  if (method === 'ping') {
    writeMessage({ jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (method === 'tools/list') {
    writeMessage({
      jsonrpc: '2.0',
      id,
      result: { tools: LISTED_TOOLS }
    });
    return;
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};
    try {
      if (toolName === 'foss_tool_search') {
        const searchRes = searchDeferredFossTools(args?.query || '', {
          role: MCP_ROLE,
          exposure: CORE_EXPOSURE,
          limit: args?.limit || 5
        });
        const formatted = serializeToolOutput(searchRes, { toolName });
        writeMessage({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: formatted.text }],
            structuredContent: formatted.structuredContent,
            isError: false
          }
        });
        return;
      }
      if (!ACTIVE_TOOL_NAMES.has(toolName) || !isActionPermittedForRole(MCP_ROLE, toolName, args?.action)) {
        throw new Error(`Tool '${toolName}' (action '${args?.action || 'default'}') is not permitted under FOSS_MCP_ROLE=${MCP_ROLE}.`);
      }
      if (IS_THIN_SKILL_EXPOSURE && isProprietaryCoreAction(toolName, args?.action)) {
        throw new Error(
          `Proprietary Core Intelligence action '${args.action}' on '${toolName}' is restricted to internal core operators (CYBER_CORE_EXPOSURE=core).`
        );
      }
      const effectiveWs = process.env.FOSS_WORKSPACE_DIR || process.cwd();
      const effectiveArgs = toolName === 'foss_state' ? { compact: true, ...args } : args;
      const result = await executeFossTool(
        toolName,
        effectiveArgs,
        effectiveWs
      );
      const spillBase = args?.targetDir || args?.dataDir || effectiveWs;
      const formatted = serializeToolOutput(result, { toolName, workspaceDir: spillBase });
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: formatted.text }],
          structuredContent: formatted.structuredContent,
          isError: false
        }
      });
    } catch (err) {
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `ERROR: ${err.message}` }],
          isError: true
        }
      });
    }
    return;
  }

  if (id !== undefined) {
    writeMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    });
  }
}

let buffer = Buffer.alloc(0);
const inFlightRequests = new Set();
const HEADER_DELIM_CRLF = Buffer.from('\r\n\r\n');
const HEADER_DELIM_LF = Buffer.from('\n\n');

function dispatchRequest(parsed) {
  const p = Promise.resolve()
    .then(() => handleRequest(parsed))
    .catch((err) => process.stderr.write(`[foss-mcp] Request error: ${err.message}\n`))
    .finally(() => inFlightRequests.delete(p));
  inFlightRequests.add(p);
}

function processBuffer() {
  while (buffer.length > 0) {
    // Check raw Buffer prefix for Content-Length framing (avoids decoding entire Buffer to UTF-8 on every chunk!)
    const firstByte = buffer[0];
    if (firstByte === 0x43 || firstByte === 0x63) {
      // 'C' or 'c' -> potential Content-Length header
      let delimIdx = buffer.indexOf(HEADER_DELIM_CRLF);
      let delimLen = 4;
      if (delimIdx === -1) {
        delimIdx = buffer.indexOf(HEADER_DELIM_LF);
        delimLen = 2;
      }
      if (delimIdx === -1) return;
      const headerStr = buffer.subarray(0, delimIdx).toString('ascii');
      const headerMatch = headerStr.match(/^Content-Length:\s*(\d+)/i);
      if (headerMatch) {
        useContentLength = true;
        const contentLen = Number.parseInt(headerMatch[1], 10);
        const headerByteLen = delimIdx + delimLen;
        if (buffer.length < headerByteLen + contentLen) return;
        const body = buffer.subarray(headerByteLen, headerByteLen + contentLen).toString('utf8');
        buffer = buffer.subarray(headerByteLen + contentLen);
        try {
          dispatchRequest(JSON.parse(body));
        } catch (err) {
          process.stderr.write(`[foss-mcp] Invalid JSON: ${err.message}\n`);
        }
        continue;
      }
    }

    // Newline-delimited JSON-RPC framing
    const nlIdx = buffer.indexOf(0x0a);
    if (nlIdx === -1) return;
    const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
    buffer = buffer.subarray(nlIdx + 1);
    if (!line) continue;
    try {
      dispatchRequest(JSON.parse(line));
    } catch (err) {
      process.stderr.write(`[foss-mcp] Invalid JSON line: ${err.message}\n`);
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  processBuffer();
});
process.stdin.on('end', () => {
  Promise.allSettled(Array.from(inFlightRequests)).finally(() => process.exit(0));
});
