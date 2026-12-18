import { Plugin } from "@opencode/plugin";
import {
  evaluateAfterTool,
  evaluateBeforeTool,
  evaluateSessionCompletion,
  findTargetStateRoot
} from "../vendor/harness/lib/policy-engine.mjs";
import { appendAuditLog, loadState } from "../vendor/harness/lib/state-machine.mjs";
import { FOSS_TOOL_SCHEMAS, executeFossTool } from "../vendor/harness/lib/tool-dispatcher.mjs";

/**
 * OpenCode v2 Native Plugin: Polyglot Minimal-Impact FOSS Vulnerability Remediator.
 *
 * Single-Source Architecture (Zero Drift):
 * 1. Hard Guardrail Hooks (GR-001..GR-010v2 + JSONL Audit Log) via context.tool.hook("execute.before" | "execute.after")
 * 2. Deterministic Stop / Session-Idle Completion Check (STOP-001, STOP-003, GR-002)
 * 3. All canonical `FOSS_TOOL_SCHEMAS` tools dynamically delegated to `executeFossTool` (pinned in Code Mode)
 */
export default Plugin.define({
  id: "foss-remediator-guardrail",

  async setup(context) {
    const workspaceDir = String(context.location?.directory || process.cwd());
    // Minified JSON output saves 25-35% whitespace tokens on every LLM tool call (set FOSS_PRETTY_JSON=1 for debug)
    const compactJson = (val: unknown) =>
      process.env.FOSS_PRETTY_JSON === "1" ? JSON.stringify(val, null, 2) : JSON.stringify(val);

    // 1. Pre-execution Guardrail Hook (GR-001..GR-009 + .foss-remediator control-file tamper block)
    await context.tool.hook("execute.before", async (evt) => {
      const decision = evaluateBeforeTool({
        tool: evt.tool,
        args: (evt.input as Record<string, any>) || {},
        cwd: workspaceDir
      });
      if (!decision.allow) {
        try {
          const stateRoot = findTargetStateRoot(workspaceDir) || workspaceDir;
          if (loadState(stateRoot)) {
            appendAuditLog(stateRoot, {
              sessionID: String((evt as any).sessionID || ""),
              agent: String((evt as any).agent || "opencode"),
              tool: evt.tool,
              decision: "BLOCK",
              ruleId: decision.ruleId,
              reason: decision.reason
            });
          }
        } catch {
          // Never mask the guardrail block error
        }
        throw new Error(`[FOSS-GUARDRAIL ${decision.ruleId}] BLOCKED: ${decision.reason}`);
      }
    });

    // 2. Post-execution Blast-Radius & Immutable Audit Hook (GR-005, GR-006)
    await context.tool.hook("execute.after", async (evt) => {
      const post = evaluateAfterTool({
        tool: evt.tool,
        args: (evt.input as Record<string, any>) || {},
        cwd: workspaceDir,
        agent: String(evt.agent || "opencode"),
        sessionID: String(evt.sessionID || "")
      });
      if (!post.allow && post.warning && evt.status === "completed" && evt.result) {
        const prev = typeof evt.result.content === "string" ? evt.result.content : "";
        evt.result = {
          ...evt.result,
          content: `${prev}\n\n[FOSS-GUARDRAIL ${post.ruleId} WARNING] ${post.warning}`
        };
      }
    });

    // 3. Deterministic Completion Gate (STOP-001, STOP-003, GR-002) when session goes idle
    if (typeof (context as any)?.event?.subscribe === "function") {
      await (context as any).event.subscribe("session.idle", async () => {
        try {
          const stateRoot = findTargetStateRoot(workspaceDir) || workspaceDir;
          const completion = evaluateSessionCompletion(stateRoot);
          if (completion.activeSession && !completion.readyToComplete) {
            const blockers = (completion.issues || []).filter((i: any) => i.severity === "BLOCK");
            appendAuditLog(stateRoot, {
              agent: "opencode",
              tool: "session.idle",
              decision: "COMPLETION_BLOCKED",
              ruleId: blockers[0]?.ruleId || "STOP-003",
              reason: blockers.map((b: any) => `[${b.ruleId}] ${b.message}`).join(" | ")
            });
          }
        } catch {
          // Non-fatal diagnostic audit
        }
      });
    }

    // 4. Register ALL canonical Polyglot FOSS Remediation tools from FOSS_TOOL_SCHEMAS (zero handler drift!)
    await context.tool.transform((tools) => {
      const pinnedOpts = { codemode: { pinned: true } } as const;
      for (const def of FOSS_TOOL_SCHEMAS) {
        tools.add({
          name: def.name,
          options: pinnedOpts,
          description: def.description,
          input: def.inputSchema as any,
          async execute(input: any) {
            const res = await executeFossTool(def.name, input || {}, workspaceDir);
            return compactJson(res);
          }
        });
      }
    });
  }
});
