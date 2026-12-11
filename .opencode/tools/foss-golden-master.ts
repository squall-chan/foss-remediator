import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import { captureGoldenMaster, diffGoldenMaster } from "../../harness/lib/golden-master.mjs";

export default tool({
  description:
    "Language-agnostic Golden Master characterization snapshot scrubber, canonical hasher, and behavioral parity diff oracle.",
  args: {
    action: tool.schema.enum(["capture", "diff"]).describe("capture normalizes and hashes a snapshot; diff compares baseline vs candidate"),
    baselinePath: tool.schema.string().describe("Path to baseline Golden Master JSON"),
    candidatePath: tool.schema.string().optional().describe("Path to candidate Golden Master JSON (required for diff)"),
    recordsJson: tool.schema.string().optional().describe("JSON array of scenario records (for capture)")
  },
  async execute(args, context) {
    const base = context.directory || process.cwd();
    const basePath = path.resolve(base, args.baselinePath);
    if (args.action === "capture") {
      const records = JSON.parse(args.recordsJson || "[]");
      return JSON.stringify(captureGoldenMaster(basePath, records), null, 2);
    }
    if (!args.candidatePath) throw new Error("candidatePath is required for diff");
    const candPath = path.resolve(base, args.candidatePath);
    return JSON.stringify(diffGoldenMaster(basePath, candPath), null, 2);
  }
});
