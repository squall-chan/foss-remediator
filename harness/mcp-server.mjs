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
import {
  FOSS_TOOL_SCHEMAS,
  executeFossTool,
  filterToolsForRole,
  isProprietaryCoreAction
} from './lib/tool-dispatcher.mjs';

const SERVER_INFO = {
  name: 'foss-remediator-mcp',
  version: '2.1.0'
};

const PRETTY_JSON = process.env.FOSS_PRETTY_JSON === '1';
const MCP_ROLE = String(process.env.FOSS_MCP_ROLE || 'all').trim().toLowerCase();
const CORE_EXPOSURE = String(process.env.CYBER_CORE_EXPOSURE || 'core').trim().toLowerCase();
const IS_THIN_SKILL_EXPOSURE =
  CORE_EXPOSURE === 'thin-skill' || MCP_ROLE === 'thin-skill' || MCP_ROLE === 'thin-reader';
const ACTIVE_TOOLS = filterToolsForRole(FOSS_TOOL_SCHEMAS, MCP_ROLE, { exposure: CORE_EXPOSURE });
const ACTIVE_TOOL_NAMES = new Set(ACTIVE_TOOLS.map((t) => t.name));

function serializeToolOutput(result) {
  return PRETTY_JSON ? JSON.stringify(result, null, 2) : JSON.stringify(result);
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
        protocolVersion: params?.protocolVersion || '2024-11-05',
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
      result: { tools: ACTIVE_TOOLS }
    });
    return;
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};
    try {
      if (!ACTIVE_TOOL_NAMES.has(toolName)) {
        throw new Error(`Tool '${toolName}' is not permitted under FOSS_MCP_ROLE=${MCP_ROLE}.`);
      }
      if (IS_THIN_SKILL_EXPOSURE && isProprietaryCoreAction(toolName, args?.action)) {
        throw new Error(
          `Proprietary Core Intelligence action '${args.action}' on '${toolName}' is restricted to internal core operators (CYBER_CORE_EXPOSURE=core).`
        );
      }
      const result = await executeFossTool(
        toolName,
        { compact: true, ...args },
        process.env.FOSS_WORKSPACE_DIR || process.cwd()
      );
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: serializeToolOutput(result) }],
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
const HEADER_DELIM_CRLF = Buffer.from('\r\n\r\n');
const HEADER_DELIM_LF = Buffer.from('\n\n');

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
          void handleRequest(JSON.parse(body));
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
      void handleRequest(JSON.parse(line));
    } catch (err) {
      process.stderr.write(`[foss-mcp] Invalid JSON line: ${err.message}\n`);
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  processBuffer();
});
process.stdin.on('end', () => process.exit(0));
