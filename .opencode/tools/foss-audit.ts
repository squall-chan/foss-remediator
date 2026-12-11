import { tool } from "@opencode-ai/plugin";
import fs from "node:fs";
import path from "node:path";
import { createCheckpoint, measureBlastRadius, rollbackCheckpoint } from "../../harness/lib/blast-radius.mjs";
import { writeEvidenceBundle, writeSessionSummary } from "../../harness/lib/evidence-bundler.mjs";
import { PHASES, loadState, saveState, transitionPhase } from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Manage Phase 3 rollback checkpoints, measure blast radius against banking budgets (snapshot or git diff), and emit HKMA TM-G-1 / C-RAF compliance evidence bundles.",
  args: {
    action: tool.schema
      .enum(["checkpoint", "rollback", "blast-radius", "bundle-evidence", "session-summary"])
      .describe("Audit/harness operation"),
    targetDir: tool.schema.string().describe("Target repository directory"),
    cveId: tool.schema.string().optional().describe("CVE identifier"),
    checkpointPath: tool.schema.string().optional().describe("Path to baseline checkpoint JSON (optional for git-diff blast-radius)"),
    payloadJson: tool.schema.string().optional().describe("JSON payload for evidence bundle or session summary")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    const state = loadState(dir);
    if (args.action === "checkpoint") {
      if (!args.cveId) throw new Error("cveId is required");
      const cp = createCheckpoint(dir, args.cveId.toUpperCase());
      return JSON.stringify({ cpPath: cp.cpPath, fileCount: Object.keys(cp.checkpoint.files).length }, null, 2);
    }
    if (args.action === "rollback") {
      if (!args.checkpointPath) throw new Error("checkpointPath is required");
      const cp = JSON.parse(fs.readFileSync(path.resolve(dir, args.checkpointPath), "utf8"));
      const rb = rollbackCheckpoint(dir, cp, state?.sealedBaselineFiles || []);
      const targetCve = (args.cveId || state?.activeCveId || "").toUpperCase();
      if (state && targetCve && state.cves?.[targetCve]) {
        state.cves[targetCve].modifiedNonTestFiles = [];
        saveState(dir, state);
        try {
          transitionPhase(dir, targetCve, PHASES.PROPOSAL_READY);
        } catch {
          // Leave current phase if already escalated
        }
      }
      return JSON.stringify({ ...rb, escalatedCve: targetCve || null }, null, 2);
    }
    if (args.action === "blast-radius") {
      const cp = args.checkpointPath
        ? JSON.parse(fs.readFileSync(path.resolve(dir, args.checkpointPath), "utf8"))
        : null;
      return JSON.stringify(
        measureBlastRadius(dir, {
          baselineSnapshot: cp ? cp.files : null,
          policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
          sealedBaselineFiles: state?.sealedBaselineFiles || []
        }),
        null,
        2
      );
    }
    if (args.action === "bundle-evidence") {
      if (!args.cveId) throw new Error("cveId is required");
      const payload = JSON.parse(args.payloadJson || "{}");
      return JSON.stringify(writeEvidenceBundle(dir, args.cveId.toUpperCase(), payload), null, 2);
    }
    if (args.action === "session-summary") {
      const results = JSON.parse(args.payloadJson || "[]");
      return JSON.stringify({ summaryPath: writeSessionSummary(dir, results) }, null, 2);
    }
    throw new Error(`Unsupported action: ${args.action}`);
  }
});
