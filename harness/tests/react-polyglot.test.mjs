import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { detectAdapter } from '../lib/adapter-loader.mjs';
import { parseCiCsvFile } from '../lib/csv-intake.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { classifyTrack, normalizeScaInput } from '../lib/sca-normalizer.mjs';
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from '../lib/impact-analyzer.mjs';
import { generateTestPlan, scaffoldTestCases } from '../lib/test-generator.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const REACT_EXAMPLE = path.join(ROOT, 'examples', 'react-remittance-portal');
const REACT_CSV = path.join(ROOT, 'examples', 'sample-react-ci-scan-report.csv');

test('polyglot node-npm adapter detects React.js portal, indexes JSX call paths, and routes all 5 tracks (A-E)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-react-polyglot-'));
  fs.cpSync(REACT_EXAMPLE, tmp, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}node_modules`) && !src.includes(`${path.sep}dist`)
  });

  const det = await detectAdapter(tmp);
  assert.equal(det.ecosystem, 'node-npm');

  const repoMap = buildRepoMap(tmp, { ecosystem: det.ecosystem });
  assert.ok(repoMap.files.some((f) => f.path.endsWith('App.jsx')), 'must index .jsx components');

  const inv = await det.adapter.inventory(tmp);
  const { rows } = parseCiCsvFile(REACT_CSV);
  const findings = normalizeScaInput(rows, { format: 'csv', repoInventory: inv });

  const routes = {};
  for (const f of findings) {
    const reach = await det.adapter.reachability(tmp, f, { coConsumers: inv.coConsumers });
    routes[f.cveId] = { finding: f, reach, route: classifyTrack(f, reach, { referenceDate: '2026-12-11', minEolMonths: 3 }) };
  }

  assert.equal(routes['CVE-2021-23337'].route.track, TRACKS.OPENVEX_NOT_AFFECTED, 'lodash _.template unreachable -> Track A');
  assert.equal(routes['CVE-2022-24999'].route.track, TRACKS.DEAD_DEPENDENCY_REMOVAL, 'qs unused -> Track B');
  assert.equal(routes['CVE-2023-45857'].route.track, TRACKS.MINOR_OR_PATCH_UPGRADE, 'axios 1.5.1 -> 1.7.9 Track C');
  assert.equal(routes['CVE-2023-45857'].route.targetVersion, '1.7.9');
  assert.equal(routes['CVE-2022-21680'].route.track, TRACKS.MAJOR_UPGRADE_DEEP_DIVE, 'marked 3.0.8 -> 12.0.2 Track D');
  assert.equal(routes['CVE-2022-21680'].route.targetVersion, '12.0.2');
  assert.equal(routes['CVE-2020-7661'].route.track, TRACKS.NO_FIX_REMEDIATION_PLAN, 'url-regex 5.0.0 EOL -> Track E');

  // Verify Track D impact & Vitest scaffold generation on React.js
  const markedFinding = { ...routes['CVE-2022-21680'].finding, targetVersion: '12.0.2' };
  const impact = analyzeMajorUpgradeImpact({
    repoDir: tmp,
    repoMap,
    finding: markedFinding,
    reachability: routes['CVE-2022-21680'].reach
  });
  assert.ok(impact.architecturalImpact.sinkFiles.some((f) => f.includes('disclosureMarkdown.js')));

  const plan = generateTestPlan({
    repoDir: tmp,
    repoMap,
    ecosystem: 'node-npm',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding: markedFinding
  });
  const scaf = scaffoldTestCases({ repoDir: tmp, repoMap, ecosystem: 'node-npm', plan, writeToTestDir: true });
  assert.ok(scaf.writtenFiles[0].endsWith('CVE_2022_21680.confidence.test.js'));
  assert.match(fs.readFileSync(scaf.writtenFiles[0], 'utf8'), /from 'vitest'/);

  // Verify Track E proposal on url-regex
  const prop = generateNoFixProposal({
    repoDir: tmp,
    repoMap,
    finding: routes['CVE-2020-7661'].finding,
    reachability: routes['CVE-2020-7661'].reach
  });
  assert.ok(fs.existsSync(prop.markdownPath));
  assert.match(fs.readFileSync(prop.markdownPath, 'utf8'), /beneficiaryLinkValidator\.js/);
});
