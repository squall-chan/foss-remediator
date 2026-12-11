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
const PY_EXAMPLE = path.join(ROOT, 'examples', 'python-flask-remittance');
const PY_CSV = path.join(ROOT, 'examples', 'sample-python-ci-scan-report.csv');

test('polyglot python-pip adapter detects Flask API, indexes Flask routes, and routes all 5 tracks (A-E)', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-py-polyglot-'));
  fs.cpSync(PY_EXAMPLE, tmp, {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}.venv`) && !src.includes(`${path.sep}__pycache__`)
  });

  const det = await detectAdapter(tmp);
  assert.equal(det.ecosystem, 'python-pip');

  const repoMap = buildRepoMap(tmp, { ecosystem: det.ecosystem });
  assert.ok(repoMap.summary.endpoints.some((e) => e.includes('/api/v1/disclosures/render')), 'must extract Flask routes');

  const inv = await det.adapter.inventory(tmp);
  const { rows } = parseCiCsvFile(PY_CSV);
  const findings = normalizeScaInput(rows, { format: 'csv', repoInventory: inv });

  const routes = {};
  for (const f of findings) {
    const reach = await det.adapter.reachability(tmp, f, { coConsumers: inv.coConsumers });
    routes[f.cveId] = { finding: f, reach, route: classifyTrack(f, reach, { referenceDate: '2026-12-11', minEolMonths: 3 }) };
  }

  assert.equal(routes['CVE-2024-34064'].route.track, TRACKS.OPENVEX_NOT_AFFECTED, 'Jinja2 xmlattr unreachable -> Track A');
  assert.equal(routes['CVE-2022-29217'].route.track, TRACKS.DEAD_DEPENDENCY_REMOVAL, 'PyJWT unused -> Track B');
  assert.equal(routes['CVE-2023-32681'].route.track, TRACKS.MINOR_OR_PATCH_UPGRADE, 'requests 2.30.0 -> 2.32.3 Track C');
  assert.equal(routes['CVE-2023-32681'].route.targetVersion, '2.32.3');
  assert.equal(routes['CVE-2022-34749'].route.track, TRACKS.MAJOR_UPGRADE_DEEP_DIVE, 'mistune 0.8.4 -> 3.0.2 Track D');
  assert.equal(routes['CVE-2022-34749'].route.targetVersion, '3.0.2');
  assert.equal(routes['CVE-2024-23342'].route.track, TRACKS.NO_FIX_REMEDIATION_PLAN, 'ecdsa 0.19.0 wontfix -> Track E');

  // Verify Track D impact & pytest scaffold generation
  const mistuneFinding = { ...routes['CVE-2022-34749'].finding, targetVersion: '3.0.2' };
  const impact = analyzeMajorUpgradeImpact({
    repoDir: tmp,
    repoMap,
    finding: mistuneFinding,
    reachability: routes['CVE-2022-34749'].reach
  });
  assert.ok(impact.architecturalImpact.sinkFiles.some((f) => f.includes('disclosure_service.py')));

  const plan = generateTestPlan({
    repoDir: tmp,
    repoMap,
    ecosystem: 'python-pip',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    finding: mistuneFinding
  });
  const scaf = scaffoldTestCases({ repoDir: tmp, repoMap, ecosystem: 'python-pip', plan, writeToTestDir: true });
  assert.ok(scaf.writtenFiles[0].endsWith('test_cve_2022_34749_confidence.py'));
  assert.match(fs.readFileSync(scaf.writtenFiles[0], 'utf8'), /import pytest/);

  // Verify Track E proposal on ecdsa
  const prop = generateNoFixProposal({
    repoDir: tmp,
    repoMap,
    finding: routes['CVE-2024-23342'].finding,
    reachability: routes['CVE-2024-23342'].reach
  });
  assert.ok(fs.existsSync(prop.markdownPath));
  assert.match(fs.readFileSync(prop.markdownPath, 'utf8'), /audit_signer\.py/);
});
