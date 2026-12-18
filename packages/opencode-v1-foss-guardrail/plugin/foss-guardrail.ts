import { createOpenCodeV1WakeController } from "../vendor/harness/lib/opencode-v1-wakeup.mjs";
import {
  evaluateAfterTool,
  evaluateBeforeTool,
  evaluateSessionCompletion,
  findTargetStateRoot
} from "../vendor/harness/lib/policy-engine.mjs";
import { appendAuditLog, loadState } from "../vendor/harness/lib/state-machine.mjs";
import { FOSS_TOOL_SCHEMAS, executeFossTool } from "../vendor/harness/lib/tool-dispatcher.mjs";

/**
 * OpenCode v1.19.x Compatible Plugin (@opencode-ai/plugin API).
 *
 * 1. Enforces deterministic banking guardrails (GR-001..GR-009 + JSONL audit log) via
 *    `tool.execute.before` and `tool.execute.after`, and registers all 8 polyglot `foss_*` tools.
 * 2. Provides a robust Automatic Wake-Up Notification Controller (`event` hook + doorbell `fs.watch`
 *    + `client.session.promptAsync` / HTTP fallback) so OpenCode v1.19.x sessions automatically wake up
 *    with ~0ms idle time when background scans complete, DLQ items arrive, or retries exhaust — without
 *    ever polling in a loop or racing active tool calls!
 */
async function buildV1Tools(workspaceDir: string) {
  let toolFactory: any = null;
  try {
    const mod = await import("@opencode-ai/plugin/tool");
    toolFactory = mod.tool || mod.default;
  } catch {
    // Allow hooks to load cleanly even when @opencode-ai/plugin/tool is not present (tools remain available via MCP/CLI)
    return undefined;
  }
  if (!toolFactory?.schema) return undefined;

  const s = toolFactory.schema;
  const toZodProp = (prop: any) => {
    if (prop.enum && Array.isArray(prop.enum)) return s.enum(prop.enum);
    if (prop.type === "boolean") return s.boolean();
    if (prop.type === "number") return s.number();
    if (prop.type === "array") return s.array(s.string());
    if (!prop.type && typeof s.union === "function") return s.union([s.string(), s.number()]);
    return s.string();
  };

  const compactJson = (val: unknown) =>
    process.env.FOSS_PRETTY_JSON === "1" ? JSON.stringify(val, null, 2) : JSON.stringify(val);

  const map: Record<string, any> = {};
  for (const def of FOSS_TOOL_SCHEMAS) {
    const req = new Set(def.inputSchema.required || []);
    const argsShape: Record<string, any> = {};
    for (const [key, prop] of Object.entries<any>(def.inputSchema.properties || {})) {
      let z = toZodProp(prop);
      if (prop.description) z = z.describe(prop.description);
      if (!req.has(key)) z = z.optional();
      argsShape[key] = z;
    }
    map[def.name] = toolFactory({
      description: def.description,
      args: argsShape,
      async execute(args: any, toolCtx: any) {
        const dir = String(toolCtx?.worktree || toolCtx?.directory || workspaceDir);
        const res = await executeFossTool(def.name, args || {}, dir);
        return compactJson(res);
      }
    });
  }
  return map;
}

export const FossGuardrailPlugin = async (ctx: any = {}) => {
  const workspaceDir = String(ctx.worktree || ctx.directory || process.cwd());
  const customTools = await buildV1Tools(workspaceDir);

  // Automatic Wake-Up Notification Controller for OpenCode v1.19.x
  const wakeController = createOpenCodeV1WakeController({
    client: ctx.client || null,
    workspaceDir,
    wakeDir: ctx.wakeDir || process.env.FOSS_WAKE_DIR || process.env.OPENCODE_WAKE_DIR || null,
    opencodeServerUrl: ctx.serverUrl || process.env.OPENCODE_SERVER_URL || null,
    enableWatcher: process.env.FOSS_WAKE_DISABLE_WATCHER !== "1"
  });

  return {
    ...(customTools ? { tool: customTools } : {}),

    // Expose controller for diagnostics / graceful teardown in tests
    _wakeController: wakeController,

    event: async ({ event }: any = {}) => {
      await wakeController.onPluginEvent(event);
      const evType = String(event?.type || "");
      if (evType === "session.idle" || evType === "session.status") {
        try {
          const stateRoot = findTargetStateRoot(workspaceDir) || workspaceDir;
          const completion = evaluateSessionCompletion(stateRoot);
          if (completion.activeSession && !completion.readyToComplete) {
            const blockers = (completion.issues || []).filter((i: any) => i.severity === "BLOCK");
            appendAuditLog(stateRoot, {
              agent: "opencode-v1",
              tool: evType,
              decision: "COMPLETION_BLOCKED",
              ruleId: blockers[0]?.ruleId || "STOP-003",
              reason: blockers.map((b: any) => `[${b.ruleId}] ${b.message}`).join(" | ")
            });
          }
        } catch {
          // Non-fatal diagnostic audit
        }
      }
    },

    "tool.execute.before": async (input: any, output?: any) => {
      const sessionID = String(input?.sessionID || "");
      if (sessionID) wakeController.onToolStart(sessionID);
      const toolName = String(input?.tool || "");
      const args = (output?.args || input?.args || {}) as Record<string, any>;
      const decision = evaluateBeforeTool({
        tool: toolName,
        args,
        cwd: workspaceDir
      });
      if (!decision.allow) {
        try {
          if (loadState(workspaceDir)) {
            appendAuditLog(workspaceDir, {
              sessionID,
              agent: String(input?.agent || "opencode-v1"),
              tool: toolName,
              decision: "BLOCK",
              ruleId: decision.ruleId,
              reason: decision.reason
            });
          }
        } catch {
          // Never mask guardrail block error
        }
        throw new Error(`[FOSS-GUARDRAIL ${decision.ruleId}] BLOCKED: ${decision.reason}`);
      }
    },

    "tool.execute.after": async (input: any, output?: any) => {
      const sessionID = String(input?.sessionID || "");
      if (sessionID) wakeController.onToolEnd(sessionID);
      const toolName = String(input?.tool || "");
      const args = (output?.args || input?.args || {}) as Record<string, any>;
      const post = evaluateAfterTool({
        tool: toolName,
        args,
        cwd: workspaceDir,
        agent: String(input?.agent || "opencode-v1"),
        sessionID
      });
      if (!post.allow && post.warning && output && typeof output.output === "string") {
        output.output = `${output.output}\n\n[FOSS-GUARDRAIL ${post.ruleId} WARNING] ${post.warning}`;
      }
    }
  };
};

export default FossGuardrailPlugin;
