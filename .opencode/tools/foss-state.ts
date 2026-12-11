import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import {
  initSession,
  loadState,
  registerCve,
  sealBaselineFiles,
  setActiveCve,
  transitionPhase
} from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Manage per-CVE FOSS remediation workflow state, phase transitions, baseline sealing, and human-approval markers in .foss-remediator/state.json",
  args: {
    action: tool.schema
      .enum(["status", "init", "set-active", "transition", "seal-baseline", "approve-plan"])
      .describe("State operation to perform"),
    targetDir: tool.schema.string().describe("Target repository directory"),
    ecosystem: tool.schema.string().optional().describe("Ecosystem ID (used with init)"),
    cveId: tool.schema.string().optional().describe("CVE identifier"),
    nextPhase: tool.schema.string().optional().describe("Target phase for transition"),
    files: tool.schema.array(tool.schema.string()).optional().describe("Relative file paths to seal for baseline")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    if (args.action === "status") {
      return JSON.stringify(loadState(dir) || { active: false, targetDir: dir }, null, 2);
    }
    if (args.action === "init") {
      return JSON.stringify(initSession(dir, { ecosystem: args.ecosystem || "unknown" }), null, 2);
    }
    if (args.action === "set-active") {
      return JSON.stringify(setActiveCve(dir, args.cveId || null), null, 2);
    }
    if (args.action === "transition") {
      if (!args.cveId || !args.nextPhase) throw new Error("cveId and nextPhase are required");
      return JSON.stringify(transitionPhase(dir, args.cveId, args.nextPhase), null, 2);
    }
    if (args.action === "seal-baseline") {
      if (!args.cveId || !args.files?.length) throw new Error("cveId and files[] are required");
      return JSON.stringify(sealBaselineFiles(dir, args.cveId, args.files), null, 2);
    }
    if (args.action === "approve-plan") {
      if (!args.cveId) throw new Error("cveId is required");
      return JSON.stringify(registerCve(dir, { cveId: args.cveId, humanApprovedPlan: true }), null, 2);
    }
    throw new Error(`Unsupported action: ${args.action}`);
  }
});
