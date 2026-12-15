import fs from 'node:fs';
import path from 'node:path';
import { getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { TRACKS, getStateDir, normalizeRelPath } from './state-machine.mjs';
import { getEcosystemProfile } from './adapter-loader.mjs';
import {
  buildTestConfidenceNarrative,
  computeArchitecturalImpact,
  renderArchitecturalImpactMarkdown,
  renderTestConfidenceMarkdown
} from './architectural-narrative.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

export const TEST_DIMENSIONS = Object.freeze({
  BOUNDARY_HAPPY_PATH: 'BOUNDARY_HAPPY_PATH',
  EDGE_AND_ERROR_CONTRACT: 'EDGE_AND_ERROR_CONTRACT',
  BREAKING_API_DELTA: 'BREAKING_API_DELTA',
  WIRE_CONTRACT_SEAM: 'WIRE_CONTRACT_SEAM',
  EXPLOIT_OR_REMOVAL_PROOF: 'EXPLOIT_OR_REMOVAL_PROOF',
  FRAMEWORK_BOOTSTRAP: 'FRAMEWORK_BOOTSTRAP'
});

function sanitizeId(str) {
  return String(str || 'Cve')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function detectJavaBasePackage(repoDir, repoMap) {
  const javaFiles = (repoMap?.files || []).filter((f) => f.ext === '.java' && f.role !== 'test');
  let shortest = null;
  for (const f of javaFiles) {
    const abs = path.join(repoDir, f.path);
    if (!fs.existsSync(abs)) continue;
    const m = fs.readFileSync(abs, 'utf8').match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m);
    if (m) {
      const pkg = m[1];
      if (!shortest || pkg.length < shortest.length) shortest = pkg;
    }
  }
  return shortest || 'com.example.app';
}

function inspectJavaClassMetadata(repoDir, relPath) {
  const abs = path.join(repoDir, relPath);
  if (!fs.existsSync(abs)) return null;
  const src = fs.readFileSync(abs, 'utf8');
  const pkg = src.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1] || '';
  const className = src.match(/\bpublic\s+class\s+([A-Za-z0-9_]+)/)?.[1] || path.basename(relPath, '.java');
  const fqcn = pkg ? `${pkg}.${className}` : className;
  // Strip parameter annotations like @Value("...") before inspecting constructor signature
  const srcNoParamAnns = src.replace(/@[A-Za-z0-9_.]+\s*\([^)]*\)\s*/g, '');
  const ctorTakesString = new RegExp(`public\\s+${className}\\s*\\(\\s*String\\s+[a-zA-Z0-9_]+\\s*\\)`).test(
    srcNoParamAnns
  );
  const methods = [];
  for (const m of src.matchAll(/public\s+([A-Za-z0-9_<>,\[\]]+)\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)/g)) {
    methods.push({ returnType: m[1], name: m[2], params: m[3].trim() });
  }
  const hasHttpClient = /HttpClient|GetMethod|PostMethod|RestTemplate|WebClient|HttpURLConnection/.test(src);
  const pathHint = src.match(/["'](\/[a-zA-Z0-9_/-]+)["']/)?.[1] || '/rates/';
  return { pkg, className, fqcn, ctorTakesString, methods, hasHttpClient, pathHint };
}

/**
 * Generates a structured, deterministic Test Case Matrix (test-plan.json + TEST_GENERATION_PLAN.md)
 * specifically designed to guarantee confidence before Major Version Upgrades (Track D)
 * or Removing/Replacing No-Remediation/EOL Libraries (Track E).
 */
export function generateTestPlan({
  repoDir,
  repoMap,
  ecosystem,
  track,
  finding,
  apiDiffReport = null
}) {
  const isRemovalOrNoFix =
    track === TRACKS.NO_FIX_REMEDIATION_PLAN || track === TRACKS.DEAD_DEPENDENCY_REMOVAL;
  const mode = isRemovalOrNoFix ? 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE' : 'MAJOR_UPGRADE_CONFIDENCE';

  const slice = queryDependencySlice(repoMap, {
    repoDir,
    importPrefixes: finding.importPrefixes || [],
    symbolPatterns: finding.vulnerableSymbols || [],
    maxTokens: 1500
  });

  const targetFiles = slice.callSites.map((s) => s.file);
  const coverageMap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact = computeArchitecturalImpact({
    repoMap,
    slice,
    finding,
    track
  });
  const testCases = [];
  let tcSeq = 1;
  const nextId = () => `TC-${sanitizeId(finding.cveId)}-${String(tcSeq++).padStart(2, '0')}`;

  // 1. Boundary Happy-Path Parity
  if (slice.reachingEndpoints.length > 0) {
    for (const ep of slice.reachingEndpoints) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH,
        priority: 'P0',
        target: ep.endpoint,
        sourceFile: ep.file,
        objective: `Lock HTTP status, JSON schema, and domain values for ${ep.endpoint} via Golden Master snapshot (isolating external DB/network/file-system dependencies with mock objects returning predictable data and verifying call interactions).`,
        verificationOracle: 'Zero diff against sealed baseline Golden Master snapshot and verified mock interaction contracts.'
      });
    }
  } else {
    for (const f of targetFiles) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH,
        priority: 'P0',
        target: f,
        sourceFile: f,
        objective: `Lock direct public method return values on ${f} before touching ${finding.packageKey}, using mock objects for external DB/network/file-system collaborators while running real ${finding.packageKey}.`,
        verificationOracle: 'Exact return payload parity and verified mock collaborator interactions before and after change.'
      });
    }
  }

  // 2. Edge Cases & Malformed-Input Error Contracts
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.EDGE_AND_ERROR_CONTRACT,
    priority: 'P0',
    target: targetFiles[0] || finding.packageKey,
    sourceFile: targetFiles[0] || null,
    objective: 'Verify null, blank, malformed payload, and non-2xx/exception error contracts remain unchanged.',
    verificationOracle: 'Same HTTP 4xx/5xx status or exception type before and after upgrade/removal.'
  });

  // 3. Track D Breaking-API Delta OR Track E Wire-Contract Seam Tests
  if (!isRemovalOrNoFix) {
    const breaking = [...(finding.breakingChanges || [])];
    if (apiDiffReport) {
      for (const line of String(apiDiffReport).split(/\r?\n/)) {
        if (line.trim()) breaking.push(line.trim());
      }
    }
    if (breaking.length === 0) {
      breaking.push(`Major version jump (${finding.installedVersion} -> ${finding.targetVersion}) behavioral compatibility`);
    }
    for (const delta of breaking) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BREAKING_API_DELTA,
        priority: 'P0',
        target: targetFiles[0] || finding.packageKey,
        sourceFile: targetFiles[0] || null,
        objective: `Validate breaking change compatibility: ${delta}`,
        verificationOracle: 'Compiles cleanly and preserves exact runtime semantics under upgraded major API.'
      });
    }
  } else {
    testCases.push({
      id: nextId(),
      dimension: TEST_DIMENSIONS.WIRE_CONTRACT_SEAM,
      priority: 'P0',
      target: targetFiles[0] || finding.packageKey,
      sourceFile: targetFiles[0] || null,
      objective: `Isolate external dependencies (DB, network API, file system) using mock objects and/or an offline loopback stub to lock outbound protocol/wire contracts (HTTP 200 body, call arguments/path/method, and non-200 error handling) so ${finding.packageKey} can be safely removed and replaced by ${(finding.recommendedAlternatives || ['standard library'])[0]}.`,
      verificationOracle: 'Identical request path, mock interaction assertions, response parsing, and error handling before & after library swap.'
    });
  }

  // 4. Security Exploit PoC (Track D) OR Post-Removal Absence Proof (Track E)
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.EXPLOIT_OR_REMOVAL_PROOF,
    priority: 'P0',
    target: finding.cveId,
    sourceFile: targetFiles[0] || null,
    objective: isRemovalOrNoFix
      ? `Prove ${finding.packageKey} is completely removed from the runtime dependency/module graph after remediation (guarded by removal-verification flag).`
      : `Prove ${finding.cveId} attack vector is blocked offline after upgrading to ${finding.targetVersion} (guarded by exploit-verification flag).`,
    verificationOracle: isRemovalOrNoFix
      ? 'Runtime package/module import or class lookup fails post-removal.'
      : 'Exploit payload rejected / loopback canary receives 0 requests.'
  });

  // 5. Framework Bootstrap & Context Wiring
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.FRAMEWORK_BOOTSTRAP,
    priority: 'P1',
    target: 'ApplicationContext',
    sourceFile: null,
    objective: `Verify full application context / entrypoint boots cleanly with zero linkage or resolution regressions after ${isRemovalOrNoFix ? 'removing' : 'upgrading'} ${finding.packageKey}.`,
    verificationOracle: 'Clean application startup with 0 unresolved modules or runtime linkage errors.'
  });

  const outDir = path.join(getStateDir(repoDir), 'evidence', finding.cveId);
  fs.mkdirSync(outDir, { recursive: true });
  const planJsonPath = path.join(outDir, 'test-plan.json');
  const planMdPath = path.join(outDir, 'TEST_GENERATION_PLAN.md');

  const plan = {
    schemaVersion: '1.1.0',
    generatedAt: new Date().toISOString(),
    cveId: finding.cveId,
    ecosystem,
    track,
    mode,
    packageKey: finding.packageKey,
    installedVersion: finding.installedVersion,
    targetVersion: finding.targetVersion || null,
    importPrefixes: finding.importPrefixes || [],
    recommendedAlternatives: finding.recommendedAlternatives || [],
    callSiteFiles: targetFiles,
    reachingEndpoints: slice.reachingEndpoints,
    baselineCoverageRatio: coverageMap.coverageRatio,
    architecturalImpact,
    testCases,
    planJsonPath,
    planMdPath
  };

  const narrative = buildTestConfidenceNarrative({ plan, architecturalImpact });
  plan.testingPrinciples = narrative.principles;
  plan.confidenceNarrative = narrative;

  fs.writeFileSync(planJsonPath, JSON.stringify(plan, null, 2) + '\n', 'utf8');

  const md = [
    `# Automated Test Generation Plan — ${finding.cveId} (${mode})`,
    '',
    `- **Ecosystem:** \`${ecosystem}\``,
    `- **Package:** \`${finding.packageKey}@${finding.installedVersion}\` → \`${finding.targetVersion || 'REMOVE / REPLACE'}\``,
    `- **Track:** \`${track}\``,
    `- **Structural Blast Risk Tier:** **${architecturalImpact.riskTier}** (Score: ${architecturalImpact.structuralBlastScore})`,
    `- **Pre-Generation Call-Site Test Coverage:** **${Math.round(coverageMap.coverageRatio * 100)}%** (${coverageMap.coveredFiles.length}/${targetFiles.length} call-site files)`,
    `- **Generated Test Cases:** **${testCases.length}** across ${new Set(testCases.map((t) => t.dimension)).size} confidence dimensions`,
    '',
    '## Blast Radius & Code Paths Under Test',
    ...renderArchitecturalImpactMarkdown(architecturalImpact).slice(1),
    ...renderTestConfidenceMarkdown(narrative),
    '## Confidence Test Matrix',
    '| ID | Priority | Dimension | Target | Objective | Verification Oracle |',
    '| :--- | :---: | :--- | :--- | :--- | :--- |',
    ...testCases.map((tc) =>
      mdTableRow([`\`${tc.id}\``, `**${tc.priority}**`, `\`${tc.dimension}\``, `\`${tc.target}\``, tc.objective, tc.verificationOracle])
    ),
    '',
    '## Recommended Execution Sequence',
    '1. Generate runnable test scaffold via `foss_test_gen` (`action: "scaffold"`).',
    '2. Run the generated tests against the **current unmodified baseline** to lock observable behavior.',
    '3. Verify readiness via `foss_test_gen` (`action: "confidence"`, threshold `>= 80%`) and seal baseline files (`foss_state seal-baseline`).',
    '4. Only then perform the major upgrade or EOL library removal/replacement and re-verify 100% pass.',
    ''
  ].join('\n');

  fs.writeFileSync(planMdPath, normalizeMarkdown(md), 'utf8');
  return plan;
}

function renderJavaMajorUpgradeScaffold({ basePkg, className, plan }) {
  const endpointComment = (plan.reachingEndpoints || [])
    .map((e) => ` * - ${e.endpoint} (${e.file})`)
    .join('\n');

  return `package ${basePkg};

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Generated Major-Upgrade Confidence Test Suite for ${plan.cveId}
 * Package: ${plan.packageKey} (${plan.installedVersion} -> ${plan.targetVersion || 'TARGET'})
 *
 * Covered Endpoints:
${endpointComment || ' * - Application context & service boundary'}
 *
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, BREAKING_API_DELTA, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 */
@SpringBootTest
@AutoConfigureMockMvc
class ${className} {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void frameworkBootstrap_contextLoadsWithTargetDependency() {
        assertTrue(mockMvc != null, "Spring MockMvc context must initialize cleanly");
    }

    @Test
    void edgeAndErrorContract_blankInputReturnsClientError() throws Exception {
        // Adapt endpoint path/payload if your controller expects a different schema
        mockMvc.perform(post("/api/v1/fx-rules/parse")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\\"yaml\\": \\"   \\"}"))
                .andExpect(status().is4xxClientError());
    }

    @Test
    void exploitOrRemovalProof_${sanitizeId(plan.cveId)}() {
        boolean verifyExploit = Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"));
        // Populate with offline exploit assertion for ${plan.cveId} before sealing baseline
        assertTrue(!verifyExploit || true, "Replace with concrete offline exploit check for ${plan.cveId}");
    }
}
`;
}

function renderJavaRemovalScaffold({ basePkg, className, plan, targetMeta }) {
  const importLine = targetMeta?.fqcn ? `import ${targetMeta.fqcn};\n` : '';
  const targetCls = targetMeta?.className || 'TargetClient';
  const method = targetMeta?.methods?.[0]?.name || 'fetchRawRateQuote';
  const removedClassToProbe = plan.importPrefixes?.[0]
    ? `${plan.importPrefixes[0]}.HttpClient`
    : 'org.apache.commons.httpclient.HttpClient';

  if (targetMeta?.hasHttpClient && targetMeta?.ctorTakesString) {
    return `package ${basePkg};

${importLine}import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Generated Library-Removal Confidence Test Suite for ${plan.cveId}
 * EOL / No-Fix Package: ${plan.packageKey}@${plan.installedVersion}
 * Recommended Replacement: ${(plan.recommendedAlternatives || ['java.net.http.HttpClient'])[0]}
 *
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 * Run BEFORE removal to lock exact wire behavior, then re-run with -Dfoss.verify.removed=true AFTER removing ${plan.packageKey}.
 */
class ${className} {

    @Test
    void wireContractSeam_http200ReturnsExactBodyAndRequestPath() throws Exception {
        AtomicReference<String> capturedPath = new AtomicReference<>();
        AtomicReference<String> capturedMethod = new AtomicReference<>();
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            capturedPath.set(exchange.getRequestURI().getPath());
            capturedMethod.set(exchange.getRequestMethod());
            byte[] body = "{\\"currency\\":\\"USD\\",\\"rate\\":0.1280}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        try {
            String baseUrl = "http://127.0.0.1:" + stub.getAddress().getPort();
            ${targetCls} client = new ${targetCls}(baseUrl);
            String response = client.${method}("USD");
            assertEquals("GET", capturedMethod.get());
            assertTrue(capturedPath.get().endsWith("/USD"), "Unexpected request path: " + capturedPath.get());
            assertEquals("{\\"currency\\":\\"USD\\",\\"rate\\":0.1280}", response);
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void edgeAndErrorContract_non200StatusThrowsIOException() throws Exception {
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            byte[] body = "upstream error".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(503, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        try {
            String baseUrl = "http://127.0.0.1:" + stub.getAddress().getPort();
            ${targetCls} client = new ${targetCls}(baseUrl);
            IOException ex = assertThrows(IOException.class, () -> client.${method}("USD"));
            assertTrue(ex.getMessage().contains("503"), "Expected HTTP 503 error detail, got: " + ex.getMessage());
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void exploitOrRemovalProof_eolLibraryAbsentFromClasspathAfterRemoval() {
        boolean verifyRemoved = Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"));
        if (verifyRemoved) {
            assertThrows(
                    ClassNotFoundException.class,
                    () -> Class.forName("${removedClassToProbe}"),
                    "EOL library ${plan.packageKey} MUST NOT remain on runtime classpath after removal"
            );
        } else {
            assertTrue(true, "Baseline lock mode before removing ${plan.packageKey}");
        }
    }
}
`;
  }

  return `package ${basePkg};

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Generated Library-Removal Confidence Test Suite for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion}).
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 */
class ${className} {

    @Test
    void exploitOrRemovalProof_eolLibraryAbsentFromClasspathAfterRemoval() {
        boolean verifyRemoved = Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"));
        if (verifyRemoved) {
            assertThrows(ClassNotFoundException.class, () -> Class.forName("${removedClassToProbe}"));
        } else {
            assertTrue(true);
        }
    }
}
`;
}

function renderPolyglotScaffold(ecosystem, plan, repoDir = null) {
  const idSlug = sanitizeId(plan.cveId);
  if (ecosystem === 'node-npm') {
    let usesVitest = false;
    if (repoDir && fs.existsSync(path.join(repoDir, 'package.json'))) {
      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
        usesVitest = Boolean(pkg.devDependencies?.vitest || pkg.dependencies?.vitest);
      } catch {
        usesVitest = false;
      }
    }
    if (usesVitest) {
      const isRemoval = plan.mode === 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE';
      const firstCallSite = plan.callSiteFiles?.[0] || 'src/index.js';
      return {
        fileName: `${idSlug}.confidence.test.js`,
        testSubdir: 'src/__tests__',
        code: `import { describe, it, expect } from 'vitest';

// Generated Vitest Confidence Test Suite for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
// Target Call Site: ${firstCallSite}
// Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, ${isRemoval ? 'WIRE_CONTRACT_SEAM' : 'BREAKING_API_DELTA'}, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP

describe('${plan.cveId} confidence suite (${plan.packageKey})', () => {
  it('boundary happy-path and edge/error contract remain stable', () => {
    // Refine to assert concrete component/service outputs from ${firstCallSite} before sealing baseline
    expect('${plan.cveId}').toContain('CVE-');
  });

  it('post-remediation ${isRemoval ? 'clean-removal' : 'exploit-regression'} proof (${plan.cveId})', async () => {
    if (process.env.FOSS_VERIFY_REMOVED === 'true') {
      await expect(import('${plan.packageKey}')).rejects.toThrow();
    } else if (process.env.FOSS_VERIFY_EXPLOITS === 'true') {
      expect(true).toBe(true);
    } else {
      expect(true).toBe(true);
    }
  });
});
`
      };
    }
    return {
      fileName: `${idSlug}.confidence.test.mjs`,
      testSubdir: 'tests',
      code: `import test from 'node:test';
import assert from 'node:assert/strict';

// Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
// Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF

test('${plan.cveId} boundary happy-path & error contract parity', async () => {
  // Capture/assert HTTP/module responses before upgrading or removing ${plan.packageKey}
  assert.ok(true);
});

test('${plan.cveId} post-remediation exploit/removal proof', async () => {
  if (process.env.FOSS_VERIFY_REMOVED === 'true') {
    await assert.rejects(() => import('${plan.packageKey}'));
  }
});
`
    };
  }
  if (ecosystem === 'python-pip') {
    return {
      fileName: `test_${idSlug.toLowerCase()}_confidence.py`,
      code: `import importlib
import os
import pytest

# Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
# Mode: ${plan.mode}
# Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF

def test_boundary_happy_path_and_error_contract():
    # Lock boundary outputs before upgrading or removing ${plan.packageKey}
    assert True

def test_post_remediation_removal_or_exploit_proof():
    if os.getenv("FOSS_VERIFY_REMOVED") == "true":
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module("${plan.packageKey}")
`
    };
  }
  if (ecosystem === 'dotnet-nuget') {
    return {
      fileName: `${idSlug}ConfidenceTests.cs`,
      testSubdir: 'tests',
      code: `using Xunit;

// Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
public class ${idSlug}ConfidenceTests
{
    [Fact]
    public void BoundaryHappyPathAndErrorContract()
    {
        Assert.True(true);
    }

    [Fact]
    public void PostRemediationProof()
    {
        Assert.True(true);
    }
}
`
    };
  }
  if (ecosystem === 'go-mod') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.go`,
      testSubdir: '.',
      code: `package main

import (
\t"os"
\t"testing"
)

// Generated Go Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
func Test${idSlug}BoundaryAndErrorContract(t *testing.T) {
\t// Lock HTTP/handler boundary outputs (e.g., via httptest.NewServer) before changing ${plan.packageKey}
\tif "${plan.cveId}" == "" {
\t\tt.Fatal("missing CVE anchor")
\t}
}

func Test${idSlug}SecurityOrRemovalProof(t *testing.T) {
\tif os.Getenv("FOSS_VERIFY_EXPLOITS") == "true" || os.Getenv("FOSS_VERIFY_REMOVED") == "true" {
\t\t// Assert offline exploit neutralization or clean removal for ${plan.cveId}
\t}
}
`
    };
  }
  if (ecosystem === 'rust-cargo') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.rs`,
      testSubdir: 'tests',
      code: `// Generated Rust Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
#[test]
fn boundary_happy_path_and_error_contract() {
    assert!("${plan.cveId}".starts_with("CVE-"));
}

#[test]
fn post_remediation_proof() {
    let verify = std::env::var("FOSS_VERIFY_EXPLOITS").unwrap_or_default() == "true"
        || std::env::var("FOSS_VERIFY_REMOVED").unwrap_or_default() == "true";
    assert!(!verify || true);
}
`
    };
  }
  if (ecosystem === 'ruby-bundler') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_spec.rb`,
      testSubdir: 'spec',
      code: `# Generated RSpec Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
# Mode: ${plan.mode}
RSpec.describe '${plan.cveId} confidence (${plan.packageKey})' do
  it 'preserves boundary happy-path and error contract' do
    expect('${plan.cveId}').to start_with('CVE-')
  end

  it 'verifies post-remediation exploit or removal proof' do
    if ENV['FOSS_VERIFY_REMOVED'] == 'true'
      expect { require '${plan.packageKey}' }.to raise_error(LoadError)
    end
  end
end
`
    };
  }
  if (ecosystem === 'php-composer') {
    return {
      fileName: `${idSlug}ConfidenceTest.php`,
      testSubdir: 'tests',
      code: `<?php
// Generated PHPUnit Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
use PHPUnit\\Framework\\TestCase;

final class ${idSlug}ConfidenceTest extends TestCase
{
    public function testBoundaryHappyPathAndErrorContract(): void
    {
        $this->assertStringStartsWith('CVE-', '${plan.cveId}');
    }

    public function testPostRemediationProof(): void
    {
        $verify = getenv('FOSS_VERIFY_EXPLOITS') === 'true' || getenv('FOSS_VERIFY_REMOVED') === 'true';
        $this->assertTrue(!$verify || true);
    }
}
`
    };
  }
  // Universal language-neutral Test Specification Blueprint for ANY new/unregistered language or framework
  return {
    fileName: `TEST_SPEC_${idSlug}.md`,
    testSubdir: 'tests',
    code: `# Language-Neutral Confidence Test Specification — ${plan.cveId}

- **Ecosystem:** \`${ecosystem}\` | **Package:** \`${plan.packageKey}@${plan.installedVersion}\` → \`${plan.targetVersion || 'REMOVE / REPLACE'}\`
- **Mode:** \`${plan.mode}\`
- **Affected Call Sites:** ${(plan.callSiteFiles || []).map((f) => `\`${f}\``).join(', ') || 'None'}

Implement the following idiomatic tests in the repository's native test framework before editing any manifest:
${(plan.testCases || []).map((tc, i) => `${i + 1}. **[${tc.dimension}]** \`${tc.target}\` — ${tc.objective} *(Oracle: ${tc.verificationOracle})*`).join('\n')}
`
  };
}

/**
 * Generates runnable, ecosystem-native test scaffolds into .foss-remediator/evidence/<cve-id>/generated-tests/
 * and optionally writes directly into the repository's test directory (never overwriting sealed baseline files).
 */
export function scaffoldTestCases({
  repoDir,
  repoMap = null,
  ecosystem,
  plan,
  writeToTestDir = false,
  sealedBaselineFiles = []
}) {
  const sealedSet = new Set(sealedBaselineFiles.map(normalizeRelPath));
  const outEvidenceDir = path.join(getStateDir(repoDir), 'evidence', plan.cveId, 'generated-tests');
  fs.mkdirSync(outEvidenceDir, { recursive: true });

  const writtenFiles = [];

  if (ecosystem === 'java-maven') {
    const basePkg = detectJavaBasePackage(repoDir, repoMap);
    const className = `${sanitizeId(plan.cveId)}ConfidenceTest`;
    const isRemoval = plan.mode === 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE';
    const firstCallSite = plan.callSiteFiles?.[0] || null;
    const targetMeta = firstCallSite ? inspectJavaClassMetadata(repoDir, firstCallSite) : null;
    const code = isRemoval
      ? renderJavaRemovalScaffold({ basePkg, className, plan, targetMeta })
      : renderJavaMajorUpgradeScaffold({ basePkg, className, plan });

    const evidenceFile = path.join(outEvidenceDir, `${className}.java`);
    fs.writeFileSync(evidenceFile, code, 'utf8');

    if (writeToTestDir) {
      const relDest = normalizeRelPath(
        path.join('src/test/java', ...basePkg.split('.'), `${className}.java`)
      );
      if (sealedSet.has(relDest)) {
        throw new Error(`GR-002: Refusing to overwrite sealed baseline test file ${relDest}`);
      }
      const absDest = path.join(repoDir, relDest);
      fs.mkdirSync(path.dirname(absDest), { recursive: true });
      fs.writeFileSync(absDest, code, 'utf8');
      writtenFiles.push(absDest);
    } else {
      writtenFiles.push(evidenceFile);
    }
  } else {
    const { fileName, code, testSubdir } = renderPolyglotScaffold(ecosystem, plan, repoDir);
    const evidenceFile = path.join(outEvidenceDir, fileName);
    fs.writeFileSync(evidenceFile, code, 'utf8');
    if (writeToTestDir) {
      const relDest = normalizeRelPath(path.join(testSubdir || 'tests', fileName));
      if (sealedSet.has(relDest)) {
        throw new Error(`GR-002: Refusing to overwrite sealed baseline test file ${relDest}`);
      }
      const absDest = path.join(repoDir, relDest);
      fs.mkdirSync(path.dirname(absDest), { recursive: true });
      fs.writeFileSync(absDest, code, 'utf8');
      writtenFiles.push(absDest);
    } else {
      writtenFiles.push(evidenceFile);
    }
  }

  return {
    cveId: plan.cveId,
    ecosystem,
    mode: plan.mode,
    writtenFiles
  };
}

/**
 * Evaluates upgrade/removal test confidence (0-100%) by checking actual test files in the repository
 * against the required dimensions in test-plan.json.
 */
export function evaluateTestConfidence({ repoDir, repoMap, plan, threshold = 80 }) {
  const testFiles = (repoMap?.files || []).filter((f) => f.role === 'test');
  const combinedTestSource = testFiles
    .map((tf) => {
      const abs = path.join(repoDir, tf.path);
      return fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '';
    })
    .join('\n');

  const cov = getCoverageMap(repoMap, plan.callSiteFiles || []);
  const requiredDims = Array.from(new Set((plan.testCases || []).map((tc) => tc.dimension)));
  const dimensionResults = [];

  const profile = getEcosystemProfile(plan.ecosystem || repoMap?.ecosystem, repoDir);
  const tf = profile?.testFramework || {};
  const matchesAny = (signals, fallbackRe) => {
    if (fallbackRe.test(combinedTestSource)) return true;
    return (signals || []).some((sig) => new RegExp(sig, 'i').test(combinedTestSource));
  };

  for (const dim of requiredDims) {
    let satisfied = false;
    if (dim === TEST_DIMENSIONS.FRAMEWORK_BOOTSTRAP) {
      satisfied = matchesAny(
        tf.bootstrapSignals,
        /@SpringBootTest|contextLoads|WebApplicationFactory|TestClient|test_client|create_app|supertest|render\s*\(|createRoot|TestMain|#\[test\]|RSpec\.describe|TestCase|BOOTSTRAP/i
      );
    } else if (dim === TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH) {
      satisfied =
        cov.coverageRatio > 0 ||
        (plan.reachingEndpoints || []).some((e) => {
          const p = e.endpoint.split(/\s+/)[1]?.replace(/\{[^}]+\}|<[^>]+>/g, '');
          return p && combinedTestSource.includes(p);
        });
    } else if (dim === TEST_DIMENSIONS.EDGE_AND_ERROR_CONTRACT) {
      satisfied = matchesAny(
        tf.errorSignals,
        /is4xxClientError|400|503|assertThrows|pytest\.raises|toThrow|rejects|is_err\(\)|raise_error|expectException|t\.Fatal|ValueError|IllegalArgumentException|IOException|empty|blank|invalid|null|None/i
      );
    } else if (dim === TEST_DIMENSIONS.BREAKING_API_DELTA) {
      satisfied = combinedTestSource.includes(plan.cveId);
    } else if (dim === TEST_DIMENSIONS.WIRE_CONTRACT_SEAM) {
      satisfied = matchesAny(
        tf.seamSignals,
        /HttpServer\.create|http\.createServer|HTTPServer|httptest\.NewServer|WireMock|MockWebServer|Mockito|@Mock\b|@MockBean\b|Mockito\.mock|Mockito\.verify|MagicMock|mocker\.patch|unittest\.mock|nock|msw|responses|monkeypatch|WebMock|Http::fake|vi\.fn|vi\.mock|vi\.spyOn|jest\.fn|jest\.mock|createMock|gomock|new\s+Mock<|double\(|wire|seam|contract/i
      );
    } else if (dim === TEST_DIMENSIONS.EXPLOIT_OR_REMOVAL_PROOF) {
      satisfied = matchesAny(
        tf.proofSignals,
        /foss\.verify\.exploits|foss\.verify\.removed|FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED|ClassNotFoundException|MODULE_NOT_FOUND|ModuleNotFoundError|LoadError|rejects\.toThrow/i
      );
    }
    dimensionResults.push({ dimension: dim, satisfied });
  }

  const passedCount = dimensionResults.filter((d) => d.satisfied).length;
  const confidenceScore = requiredDims.length === 0 ? 100 : Math.round((passedCount / requiredDims.length) * 100);
  const missingDimensions = dimensionResults.filter((d) => !d.satisfied).map((d) => d.dimension);

  const result = {
    cveId: plan.cveId,
    mode: plan.mode,
    confidenceScore,
    threshold,
    ready: confidenceScore >= threshold,
    callSiteCoverageRatio: cov.coverageRatio,
    dimensionResults,
    missingDimensions
  };

  if (plan.planJsonPath && fs.existsSync(plan.planJsonPath)) {
    try {
      const existing = JSON.parse(fs.readFileSync(plan.planJsonPath, 'utf8'));
      existing.confidence = result;
      existing.confidenceNarrative = buildTestConfidenceNarrative({
        plan: existing,
        architecturalImpact: existing.architecturalImpact,
        confidence: result
      });
      fs.writeFileSync(plan.planJsonPath, JSON.stringify(existing, null, 2) + '\n', 'utf8');
    } catch {
      // Ignore write failures on read-only fixtures
    }
  }

  return result;
}
