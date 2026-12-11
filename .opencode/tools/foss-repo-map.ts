import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import { detectAdapter } from "../../harness/lib/adapter-loader.mjs";
import { buildRepoMap, getCoverageMap, queryDependencySlice } from "../../harness/lib/repo-map.mjs";
import { normalizeScaInput } from "../../harness/lib/sca-normalizer.mjs";

export default tool({
  description:
    "Context-efficient structural source map tool. Builds cached .foss-remediator/repo-map.json and returns dependency-ranked, token-budgeted call-graph slices (<=1500 tokens) instead of reading entire repositories.",
  args: {
    action: tool.schema.enum(["build", "slice", "coverage-map"]).describe("Operation to execute"),
    targetDir: tool.schema.string().describe("Target repository directory"),
    cveId: tool.schema.string().optional().describe("CVE ID to slice call sites for"),
    importPrefixes: tool.schema.array(tool.schema.string()).optional().describe("Optional package import prefixes"),
    targetFiles: tool.schema.array(tool.schema.string()).optional().describe("Relative file paths for coverage-map"),
    maxTokens: tool.schema.number().default(1500).describe("Strict token ceiling for returned dependency slice")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    const det = await detectAdapter(dir);
    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });

    if (args.action === "build") {
      return JSON.stringify(
        {
          ecosystem: det.ecosystem,
          summary: repoMap.summary,
          topCentralFiles: [...repoMap.files]
            .sort((a, b) => b.centralityScore - a.centralityScore)
            .slice(0, 10)
            .map((f) => ({ path: f.path, role: f.role, centralityScore: f.centralityScore, endpoints: f.httpEndpoints }))
        },
        null,
        2
      );
    }

    if (args.action === "slice") {
      let importPrefixes = args.importPrefixes || [];
      let symbolPatterns: string[] = [];
      if (args.cveId) {
        const enriched = normalizeScaInput([{ cveId: args.cveId }], { format: "csv" })[0];
        if (!importPrefixes.length) importPrefixes = enriched.importPrefixes;
        symbolPatterns = enriched.vulnerableSymbols;
      }
      const slice = queryDependencySlice(repoMap, {
        repoDir: dir,
        importPrefixes,
        symbolPatterns,
        maxTokens: args.maxTokens || 1500
      });
      return JSON.stringify(slice, null, 2);
    }

    if (args.action === "coverage-map") {
      return JSON.stringify(getCoverageMap(repoMap, args.targetFiles || []), null, 2);
    }

    throw new Error(`Unsupported action: ${args.action}`);
  }
});
