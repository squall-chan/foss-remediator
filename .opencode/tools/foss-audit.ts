import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import { createCheckpoint, measureBlastRadius, rollbackCheckpoint } from "../../harness/lib/blast-radius.mjs";
import { writeEvidenceBundle, writeSessionSummary } from "../../harness/lib/evidence-bundler.mjs";
import { loadState } from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Manage Phase 3 rollback checkpoints, measure blast radius against banking budgets, and emit HKMA TM-G-1 / C-RAF compliance evidence bundles.",
  args: {
    action: tool.schema
      .enum(["checkpoint", "rollback", "blast-radius", "bundle-evidence", "session-summary"])
      .describe("Audit/harness operation"),
    targetDir: tool.schema.string().describe("Target repository directory"),
    cveId: tool.schema.string().optional().describe("CVE identifier"),
    checkpointPath: tool.schema.string().optional().describe("Path to baseline checkpoint JSON"),
    payloadJson: tool.schema.string().optional().describe("JSON payload for evidence bundle or session summary")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    const state = loadState(dir);
    if (args.action === "checkpoint") {
      if (!args.cveId) throw new Error("cveId is required");
      const cp = createCheckpoint(dir, args.cveId);
      return JSON.stringify({ cpPath: cp.cpPath, fileCount: Object.keys(cp.checkpoint.files).length }, null, 2);
    }
    if (args.action === "rollback") {
      if (!args.checkpointPath) throw new Error("checkpointPath is required");
      const fs = await import("node:fs");
      const cp = JSON.parse(fs.readFileSync(path.resolve(dir, args.checkpointPath), "utf8"));
      return JSON.stringify(rollbackCheckpoint(dir, cp, state?.sealedBaselineFiles || []), null, 2);
    }
    if (args.action === "blast-radius") {
      if (!args.checkpointPath) throw new Error("checkpointPath is required");
      const fs = await import("node:fs");
      const cp = JSON.parse(fs.readFileSync(path.resolve(dir, args.checkpointPath), "utf8"));
      return JSON.stringify(
        measureBlastRadius(dir, {
          baselineSnapshot: cp.files,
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
      return JSON.stringify(writeEvidenceBundle(dir, args.cveId, payload), null, 2);
    }
    if (args.action === "session-summary") {
      const results = JSON.parse(args.payloadJson || "[]");
      return JSON.stringify({ summaryPath: writeSessionSummary(dir, results) }, null, 2);
    }
    throw new Error(`Unsupported action: ${args.action}`);
  }
});
