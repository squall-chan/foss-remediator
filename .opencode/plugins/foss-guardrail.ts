import type { Plugin } from "@opencode-ai/plugin";
import { evaluateAfterTool, evaluateBeforeTool } from "../../harness/lib/policy-engine.mjs";

/**
 * Banking-grade OpenCode Guardrail Plugin for Polyglot FOSS Vulnerability Remediation.
 *
 * Enforces:
 * - GR-001: Blocks manifest edits until characterization baseline is locked (BASELINE_LOCKED)
 * - GR-002: Test-Integrity Lock — blocks tampering with sealed baseline tests/snapshots
 * - GR-003: Globally blocks test-skip flags (-DskipTests, --no-verify) & force pushes
 * - GR-004: Globally blocks secret, keystore, and prod-config access
 * - GR-005: Per-CVE blast-radius budget (default: max 5 non-test files)
 * - GR-006: Append-only JSONL compliance audit log (.foss-remediator/audit-log.jsonl)
 * - GR-007: Blocks Major-upgrade edits until coverage/impact deep-dive & supplemented tests are sealed
 * - GR-008: Blocks edits on NO_FIX CVEs until human Architect/AppSec sign-off
 * - GR-009: Blocks manifest upgrades to imminent-EOL versions (< 3 months remaining OSS support)
 */
export const FossGuardrailPlugin: Plugin = async ({ directory }) => {
  const workspaceDir = directory || process.cwd();

  return {
    "tool.execute.before": async (input, output) => {
      const decision = evaluateBeforeTool({
        tool: input.tool,
        args: output?.args || {},
        cwd: workspaceDir
      });

      if (!decision.allow) {
        throw new Error(`[FOSS-GUARDRAIL ${decision.ruleId}] BLOCKED: ${decision.reason}`);
      }
    },

    "tool.execute.after": async (input, output) => {
      const post = evaluateAfterTool({
        tool: input.tool,
        args: input.args || {},
        cwd: workspaceDir,
        agent: input.agent || "opencode",
        sessionID: input.sessionID || null
      });

      if (!post.allow && post.warning) {
        output.output = `${output.output || ""}\n\n[FOSS-GUARDRAIL ${post.ruleId} WARNING] ${post.warning}`;
      }
    }
  };
};

export default FossGuardrailPlugin;
