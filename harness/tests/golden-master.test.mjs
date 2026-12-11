import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { captureGoldenMaster, diffGoldenMaster } from '../lib/golden-master.mjs';

test('golden-master scrubs dynamic timestamps/UUIDs and detects real behavioral drift', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-gm-'));
  try {
    const basePath = path.join(dir, 'baseline.json');
    const samePath = path.join(dir, 'candidate-same.json');
    const driftPath = path.join(dir, 'candidate-drift.json');

    captureGoldenMaster(basePath, [
      {
        scenario: 'quote-hkd-usd',
        status: 200,
        body: {
          refId: '550e8400-e29b-41d4-a716-446655440000',
          createdAt: '2026-12-11T09:00:01Z',
          feeHkd: 45.0,
          netAmountUsd: 1275.5
        }
      }
    ]);

    captureGoldenMaster(samePath, [
      {
        scenario: 'quote-hkd-usd',
        status: 200,
        body: {
          refId: '99999999-1111-4222-8333-444444444444',
          createdAt: '2026-12-11T10:15:22Z',
          feeHkd: 45.0,
          netAmountUsd: 1275.5
        }
      }
    ]);

    captureGoldenMaster(driftPath, [
      {
        scenario: 'quote-hkd-usd',
        status: 200,
        body: {
          refId: '99999999-1111-4222-8333-444444444444',
          createdAt: '2026-12-11T10:15:22Z',
          feeHkd: 50.0,
          netAmountUsd: 1275.5
        }
      }
    ]);

    const okDiff = diffGoldenMaster(basePath, samePath);
    assert.equal(okDiff.matched, true);
    assert.equal(okDiff.diffs.length, 0);

    const badDiff = diffGoldenMaster(basePath, driftPath);
    assert.equal(badDiff.matched, false);
    assert.ok(badDiff.diffs.some((d) => d.path.includes('feeHkd')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
