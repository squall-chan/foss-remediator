#!/usr/bin/env node
/**
 * Deterministic Lifecycle Hook Runner for VS Code GitHub Copilot (PreToolUse / PostToolUse).
 * Reads hook JSON payload from stdin, maps VS Code Copilot tool names to the canonical
 * banking policy engine (GR-001..GR-009 + JSONL audit log), and deterministically blocks
 * violations outside the LLM reasoning loop.
 */
import { evaluateAfterTool, evaluateBeforeTool, evaluateSessionCompletion, findTargetStateRoot } from './lib/policy-engine.mjs';
import { appendAuditLog, loadState } from './lib/state-machine.mjs';

const COPILOT_TOOL_MAP = {
  run_in_terminal: 'bash',
  terminal: 'bash',
  bash: 'bash',
  shell: 'bash',
  replace_string_in_file: 'edit',
  multi_replace_string_in_file: 'multiedit',
  create_file: 'write',
  edit_file: 'edit',
  write_file: 'write',
  read_file: 'read',
  view_file: 'read'
};

function normalizeCopilotArgs(rawInput = {}) {
  const args = { ...rawInput };
  if (!args.filePath && (args.file || args.path || args.uri || args.targetFile)) {
    args.filePath = args.file || args.path || args.uri || args.targetFile;
  }
  if (!args.command && (args.cmd || args.commandLine)) {
    args.command = args.cmd || args.commandLine;
  }
  if (!args.newString && (args.newText || args.content || args.replacement)) {
    args.newString = args.newText || args.content || args.replacement;
  }
  return args;
}

const phaseArg = process.argv[2] || 'pre';
const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', () => {
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  let payload = {};
  try {
    payload = raw ? JSON.parse(raw) : {};
  } catch {
    payload = {};
  }

  const rawTool = String(payload.tool_name || payload.toolName || payload.tool || '').trim();
  const mappedTool = COPILOT_TOOL_MAP[rawTool] || rawTool;
  const args = normalizeCopilotArgs(payload.tool_input || payload.toolInput || payload.input || payload.args || {});
  const cwd = String(payload.cwd || payload.workspaceDir || process.cwd());
  const sessionID = String(payload.session_id || payload.sessionId || 'vscode-copilot');

  if (phaseArg === 'stop') {
    const targetRoot = findTargetStateRoot(cwd) || cwd;
    const completion = evaluateSessionCompletion(targetRoot);
    if (completion.activeSession && !completion.readyToComplete) {
      const blockers = (completion.issues || []).filter((i) => i.severity === 'BLOCK');
      const reason = blockers.map((b) => `[${b.ruleId}] ${b.message}`).join(' | ');
      try {
        if (loadState(targetRoot)) {
          appendAuditLog(targetRoot, {
            sessionID,
            agent: 'vscode-copilot',
            tool: 'stop-hook',
            decision: 'BLOCK',
            ruleId: blockers[0]?.ruleId || 'STOP-003',
            reason
          });
        }
      } catch {
        // Never mask block verdict
      }
      const msg = `[FOSS-GUARDRAIL STOP] BLOCKED: ${reason}`;
      process.stdout.write(
        JSON.stringify({
          continue: false,
          stopReason: msg,
          systemMessage: msg,
          hookSpecificOutput: {
            hookEventName: 'Stop',
            decision: 'block',
            reason: msg
          }
        }) + '\n'
      );
      process.exit(2);
    }
    process.stdout.write(JSON.stringify({ continue: true }) + '\n');
    process.exit(0);
  }

  if (phaseArg === 'post') {
    const post = evaluateAfterTool({ tool: mappedTool, args, cwd, agent: 'vscode-copilot', sessionID });
    process.stdout.write(
      JSON.stringify({
        continue: true,
        ...(post.warning ? { systemMessage: `[FOSS-GUARDRAIL ${post.ruleId}] ${post.warning}` } : {})
      }) + '\n'
    );
    process.exit(0);
  }

  const decision = evaluateBeforeTool({ tool: mappedTool, args, cwd });
  if (!decision.allow) {
    try {
      if (loadState(cwd)) {
        appendAuditLog(cwd, {
          sessionID,
          agent: 'vscode-copilot',
          tool: mappedTool,
          decision: 'BLOCK',
          ruleId: decision.ruleId,
          reason: decision.reason
        });
      }
    } catch {
      // Never mask block verdict
    }
    const msg = `[FOSS-GUARDRAIL ${decision.ruleId}] BLOCKED: ${decision.reason}`;
    process.stdout.write(
      JSON.stringify({
        continue: false,
        permissionDecision: 'deny',
        permissionDecisionReason: msg,
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: msg
        }
      }) + '\n'
    );
    process.exit(2);
  }

  process.stdout.write(JSON.stringify({ continue: true, permissionDecision: 'allow' }) + '\n');
  process.exit(0);
});
