import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  discoverAgentContextFiles,
  extractAgentDirectives,
  loadSdlcContext,
  parseConfluenceRef
} from '../lib/sdlc-context.mjs';
import { writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { initSession, registerCve } from '../lib/state-machine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('parseConfluenceRef derives REST API endpoints for viewpage, wiki spaces, and display URLs', () => {
  const dc = parseConfluenceRef('https://confluence.hkbank.internal/pages/viewpage.action?pageId=884422');
  assert.equal(dc.kind, 'http-confluence');
  assert.equal(dc.pageId, '884422');
  assert.equal(
    dc.candidateUrls[0],
    'https://confluence.hkbank.internal/rest/api/content/884422?expand=body.storage,version,space'
  );

  const cloud = parseConfluenceRef('https://hkbank.atlassian.net/wiki/spaces/SDLC/pages/771122/FOSS-Remediation-SOP');
  assert.equal(cloud.pageId, '771122');
  assert.equal(cloud.spaceKey, 'SDLC');
  assert.equal(
    cloud.candidateUrls[0],
    'https://hkbank.atlassian.net/wiki/rest/api/content/771122?expand=body.storage,version,space'
  );

  const disp = parseConfluenceRef('https://confluence.hkbank.internal/display/SEC/CAB+Change+Process');
  assert.equal(disp.spaceKey, 'SEC');
  assert.equal(disp.title, 'CAB Change Process');
  assert.match(disp.candidateUrls[0], /spaceKey=SEC&title=CAB%20Change%20Process/);
});

test('discoverAgentContextFiles reads Agent.md without case-insensitive duplicates and loadSdlcContext fetches Confluence via PAT', async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-sdlc-ctx-'));
  const confluenceUrl = 'https://confluence.hkbank.internal/pages/viewpage.action?pageId=884422';

  fs.writeFileSync(
    path.join(tmpRepo, 'Agent.md'),
    [
      '# Engineering SDLC Instructions',
      '',
      '## Bank SDLC Alignment',
      `- Connect to internal Confluence via MCP or PAT to align SDLC gates: ${confluenceUrl}`,
      '- All remediation branches must include the Jira security ticket prefix (`fix/SEC-XXXX`).',
      '- Attach ServiceNow CAB change ticket ID before merging to release branches.'
    ].join('\n'),
    'utf8'
  );

  const found = discoverAgentContextFiles(tmpRepo);
  assert.equal(found.length, 1, 'Agent.md must be discovered once (deduplicated on Windows NTFS)');
  assert.match(found[0].relPath, /Agent\.md/i);

  const dirs = extractAgentDirectives(found[0].content);
  assert.equal(dirs.mentionsConfluenceMcp, true);
  assert.deepEqual(dirs.confluenceUrls, [confluenceUrl]);
  assert.ok(dirs.sdlcDirectives.length >= 2);

  const seenHeaders = [];
  const mockFetch = async (url, init) => {
    seenHeaders.push({ url, auth: init.headers.Authorization });
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          id: '884422',
          title: 'HK Bank FOSS Vulnerability SDLC Standard',
          space: { key: 'SDLC' },
          version: { number: 7 },
          body: {
            storage: {
              value:
                '<h1>SDLC Release Gates</h1><ul><li>Require CAB approval for all CRITICAL security changes before production rollout.</li><li>Verify Sonatype IQ policy scan is green in staging pipeline.</li></ul>'
            }
          }
        })
    };
  };

  const ctx = await loadSdlcContext(tmpRepo, {
    fetchImpl: mockFetch,
    env: { CONFLUENCE_PAT: 'pat-demo-token' }
  });

  assert.equal(seenHeaders.length, 1);
  assert.equal(seenHeaders[0].auth, 'Bearer pat-demo-token');
  assert.equal(ctx.confluencePages.length, 1);
  assert.equal(ctx.confluencePages[0].title, 'HK Bank FOSS Vulnerability SDLC Standard');
  assert.equal(ctx.confluencePages[0].spaceKey, 'SDLC');
  assert.ok(ctx.sdlcDirectives.some((d) => d.includes('CAB approval')));
  assert.ok(fs.existsSync(path.join(tmpRepo, '.foss-remediator', 'sdlc-context.json')));

  // Verify HUMAN_REVIEW_REPORT.md renders Section 5 SDLC & Internal Confluence Alignment cleanly
  initSession(tmpRepo, { ecosystem: 'java-maven', repoUrl: 'https://github.hkbank.internal/payments/demo' });
  registerCve(tmpRepo, {
    cveId: 'CVE-2022-42889',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    targetVersion: '1.12.0',
    track: 'MINOR_OR_PATCH_UPGRADE',
    severity: 'CRITICAL',
    phase: 'EVIDENCE_READY'
  });

  const rep = writeHumanReviewReport(tmpRepo);
  const md = fs.readFileSync(rep.reportPath, 'utf8');
  assert.match(md, /## 5\. SDLC & Internal Confluence Alignment/);
  assert.match(md, /HK Bank FOSS Vulnerability SDLC Standard/);
  assert.match(md, /## 6\. Sign-Off Checklist \(HITL\)/);
  assert.equal(validateMarkdownFormat(md).valid, true);
});

test('CLI sdlc-context supports offline --confluence-map and deferred MCP guidance when unauthenticated', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-sdlc-cli-'));
  const url = 'https://confluence.hkbank.internal/wiki/spaces/SDLC/pages/10101/Remediation-SOP';
  fs.writeFileSync(
    path.join(tmpRepo, 'Agent.md'),
    `# Team SDLC\n- Follow Confluence SOP: ${url}\n`,
    'utf8'
  );

  // Without PAT or map: defers cleanly and emits MCP guidance without failing
  const deferredOut = JSON.parse(
    execFileSync(process.execPath, [path.join(ROOT, 'harness', 'cli.mjs'), 'sdlc-context', '--target', tmpRepo], {
      encoding: 'utf8',
      env: { ...process.env, CONFLUENCE_PAT: '', CONFLUENCE_TOKEN: '', CONFLUENCE_USER: '' }
    })
  );
  assert.equal(deferredOut.agentFiles.length, 1);
  assert.equal(deferredOut.confluencePages[0].loaded, false);
  assert.match(deferredOut.agentGuidance, /Confluence MCP/);

  // With offline --confluence-map: loads local markdown/JSON cache cleanly
  const cachedMd = path.join(tmpRepo, 'cached-sop.md');
  fs.writeFileSync(cachedMd, '# Bank SDLC SOP\n- Require dual sign-off from AppSec and Change Advisory Board (CAB).\n', 'utf8');
  const mapPath = path.join(tmpRepo, 'confluence-map.json');
  fs.writeFileSync(mapPath, JSON.stringify({ [url]: cachedMd }), 'utf8');

  const loadedOut = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'sdlc-context', '--target', tmpRepo, '--confluence-map', mapPath],
      { encoding: 'utf8' }
    )
  );
  assert.equal(loadedOut.confluencePages[0].title, 'Bank SDLC SOP');
  assert.ok(loadedOut.sdlcDirectives.some((d) => d.includes('Change Advisory Board')));
});
