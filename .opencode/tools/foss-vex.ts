import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import { createOpenVexDocument, writeOpenVexFile } from "../../harness/lib/openvex.mjs";
import { getStateDir } from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Generate and validate an OpenVEX v0.2.0 security advisory document for Track A unreachable CVEs or verified inline mitigations.",
  args: {
    targetDir: tool.schema.string().describe("Target repository directory"),
    cveId: tool.schema.string().describe("CVE identifier"),
    productPurl: tool.schema.string().describe("Package URL (purl) of the component"),
    status: tool.schema.enum(["not_affected", "affected", "fixed", "under_investigation"]).default("not_affected"),
    justification: tool.schema
      .enum([
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist"
      ])
      .default("vulnerable_code_not_in_execute_path"),
    impactStatement: tool.schema.string().describe("Human-readable proof of why the product is not affected"),
    evidenceRefs: tool.schema.array(tool.schema.string()).optional().describe("File:line references supporting the statement")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    const doc = createOpenVexDocument({
      productPurl: args.productPurl,
      cveId: args.cveId,
      status: args.status,
      justification: args.justification,
      impactStatement: args.impactStatement,
      evidenceRefs: args.evidenceRefs || []
    });
    const outPath = path.join(getStateDir(dir), "evidence", args.cveId.toUpperCase(), `${args.cveId.toUpperCase()}.openvex.json`);
    writeOpenVexFile(outPath, doc);
    return JSON.stringify({ valid: true, outPath, doc }, null, 2);
  }
});
