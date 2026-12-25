import { spawnSync } from 'node:child_process';
import { buildSanitizedSubprocessEnv, spawnAsync } from './exec-async.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { detectAdapter } from './adapter-loader.mjs';
import { detectWindowsDevDrive, hasExecutableOnPath } from './build-accelerator.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { getStateDir } from './state-machine.mjs';

const _probeCache = new Map();
const _probeAsyncCache = new Map();

async function probeCommandAsync(cmd, args = ['--version']) {
  if (cmd === 'node' && (args[0] === '-v' || args[0] === '--version')) {
    return { available: true, version: process.version };
  }
  const cacheKey = `${cmd}::${args.join(' ')}`;
  if (_probeCache.has(cacheKey)) return _probeCache.get(cacheKey);
  if (_probeAsyncCache.has(cacheKey)) return _probeAsyncCache.get(cacheKey);
  const isWin = process.platform === 'win32';
  const safeEnv = buildSanitizedSubprocessEnv(process.env);
  const p = (isWin
    ? spawnAsync('cmd.exe', ['/d', '/c', cmd, ...args], { env: safeEnv, timeoutMs: 8000 })
    : spawnAsync(cmd, args, { env: safeEnv, timeoutMs: 8000 })
  )
    .then((res) => {
      const text = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
      const firstLine = text.split(/\r?\n/).find((l) => l.trim()) || '';
      const result = { available: res.status === 0, version: firstLine.slice(0, 120) || null };
      _probeCache.set(cacheKey, result);
      return result;
    })
    .catch(() => {
      const result = { available: false, version: null };
      _probeCache.set(cacheKey, result);
      return result;
    })
    .finally(() => _probeAsyncCache.delete(cacheKey));
  _probeAsyncCache.set(cacheKey, p);
  return p;
}

function probeCommand(cmd, args = ['--version']) {
  if (cmd === 'node' && (args[0] === '-v' || args[0] === '--version')) {
    return { available: true, version: process.version };
  }
  const cacheKey = `${cmd}::${args.join(' ')}`;
  if (_probeCache.has(cacheKey)) return _probeCache.get(cacheKey);
  const isWin = process.platform === 'win32';
  const safeEnv = buildSanitizedSubprocessEnv(process.env);
  const res = isWin
    ? spawnSync('cmd.exe', ['/d', '/c', cmd, ...args], { encoding: 'utf8', env: safeEnv, timeout: 8000 })
    : spawnSync(cmd, args, { encoding: 'utf8', env: safeEnv, timeout: 8000 });
  const text = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  const firstLine = text.split(/\r?\n/).find((l) => l.trim()) || '';
  const result = {
    available: res.status === 0,
    version: firstLine.slice(0, 120) || null
  };
  _probeCache.set(cacheKey, result);
  return result;
}

function ecosystemPrepSteps(ecosystem, repoDir) {
  const isWin = process.platform === 'win32';
  if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
    const isGradle = ecosystem === 'java-gradle';
    return {
      runtimeChecks: [
        { name: 'Java JDK', probe: probeCommand('java', ['-version']), required: true },
        { name: isGradle ? 'Gradle' : 'Maven / Wrapper', probe: fs.existsSync(path.join(repoDir, isGradle ? 'gradlew' : 'mvnw')) ? { available: true, version: 'Project wrapper present' } : probeCommand(isGradle ? 'gradle' : 'mvn', ['-version']), required: true }
      ],
      cacheChecks: [
        {
          name: isGradle ? 'Gradle cache (~/.gradle)' : 'Maven local repo (~/.m2/repository)',
          ready: fs.existsSync(path.join(os.homedir(), isGradle ? '.gradle' : '.m2', isGradle ? 'caches' : 'repository')),
          detail: isGradle ? '~/.gradle/caches' : '~/.m2/repository'
        },
        {
          name: 'Corporate mirror settings (~/.m2/settings.xml)',
          ready: fs.existsSync(path.join(os.homedir(), '.m2', 'settings.xml')),
          detail: 'Optional for internal Nexus/Artifactory mirrors'
        }
      ],
      setupCommands: isGradle
        ? [
            '# 1. Ensure JDK & JAVA_HOME are configured (via corporate software center or Adoptium/Temurin)',
            'java -version',
            '# 2. Warm local Gradle dependency cache before launching restricted agent session',
            isWin ? '.\\gradlew.bat test --refresh-dependencies' : './gradlew test --refresh-dependencies',
            '# 3. For subsequent offline agent runs, use --offline',
            isWin ? '.\\gradlew.bat test --offline' : './gradlew test --offline'
          ]
        : [
            '# 1. Ensure JDK 17+ & JAVA_HOME are configured',
            'java -version',
            '# 2. Configure corporate Nexus/Artifactory mirror in ~/.m2/settings.xml (and corporate CA in JDK cacerts if using TLS proxy)',
            '# 3. Pre-warm Maven dependency cache & verify clean baseline build while internet/mirror access is active',
            isWin ? '.\\mvnw.cmd -B dependency:go-offline test' : './mvnw -B dependency:go-offline test',
            '# 4. Optional offline verification test inside restricted agent sandbox',
            isWin ? '.\\mvnw.cmd -B -o test' : './mvnw -B -o test'
          ]
    };
  }

  if (ecosystem === 'node-npm') {
    return {
      runtimeChecks: [
        { name: 'Node.js', probe: probeCommand('node', ['-v']), required: true },
        { name: 'npm', probe: probeCommand('npm', ['-v']), required: true }
      ],
      cacheChecks: [
        { name: 'node_modules installed', ready: fs.existsSync(path.join(repoDir, 'node_modules')), detail: 'node_modules/' },
        { name: 'package-lock.json present', ready: fs.existsSync(path.join(repoDir, 'package-lock.json')), detail: 'Deterministic lockfile' }
      ],
      setupCommands: [
        '# 1. Verify Node.js (>= 20) and npm',
        'node -v && npm -v',
        '# 2. If behind a corporate proxy / Nexus npm registry, configure .npmrc and corporate root CA',
        'npm config set registry https://<your-nexus-or-npmjs>/repository/npm-group/',
        isWin ? '$env:NODE_EXTRA_CA_CERTS = "C:\\certs\\corporate-root-ca.pem"' : 'export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corporate-root-ca.pem',
        '# 3. Pre-install dependencies and verify baseline test & build while registry access is active',
        'npm install --ignore-scripts --no-audit --no-fund',
        'npm test'
      ]
    };
  }

  if (ecosystem === 'python-pip') {
    const venvPy = path.join(repoDir, '.venv', isWin ? 'Scripts' : 'bin', isWin ? 'python.exe' : 'python');
    return {
      runtimeChecks: [
        { name: 'Python', probe: probeCommand(isWin ? 'python' : 'python3', ['--version']), required: true },
        { name: 'Project virtualenv (.venv)', probe: fs.existsSync(venvPy) ? { available: true, version: venvPy } : { available: false, version: null }, required: true }
      ],
      cacheChecks: [
        { name: 'Isolated .venv present', ready: fs.existsSync(venvPy), detail: '.venv/' },
        { name: 'Offline wheelhouse (optional)', ready: fs.existsSync(path.join(repoDir, 'wheelhouse')), detail: 'wheelhouse/ for air-gapped pip --no-index' }
      ],
      setupCommands: [
        '# 1. Create an isolated virtual environment inside the repository',
        isWin ? 'python -m venv .venv' : 'python3 -m venv .venv',
        '# 2. If behind a corporate proxy / internal PyPI mirror, set PIP_INDEX_URL and PIP_CERT',
        isWin ? '$env:PIP_CERT = "C:\\certs\\corporate-root-ca.pem"' : 'export PIP_CERT=/etc/ssl/certs/corporate-root-ca.pem',
        '# 3. Install baseline dependencies & pre-download wheels while internet/mirror access is active',
        isWin ? '.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt' : './.venv/bin/python -m pip install -r requirements.txt',
        '# 4. Verify baseline tests pass before starting the remediation agent',
        isWin ? '.\\.venv\\Scripts\\python.exe -m pytest -q' : './.venv/bin/python -m pytest -q'
      ]
    };
  }

  if (ecosystem === 'go-mod') {
    return {
      runtimeChecks: [{ name: 'Go toolchain', probe: probeCommand('go', ['version']), required: true }],
      cacheChecks: [{ name: 'go.sum lockfile', ready: fs.existsSync(path.join(repoDir, 'go.sum')), detail: 'go.sum' }],
      setupCommands: [
        'go version',
        '# Set GOPROXY to corporate Athens/Artifactory proxy if required',
        'go mod download && go test ./...'
      ]
    };
  }

  if (ecosystem === 'rust-cargo') {
    return {
      runtimeChecks: [{ name: 'Cargo / Rust', probe: probeCommand('cargo', ['--version']), required: true }],
      cacheChecks: [{ name: 'Cargo.lock present', ready: fs.existsSync(path.join(repoDir, 'Cargo.lock')), detail: 'Cargo.lock' }],
      setupCommands: ['cargo --version', 'cargo fetch && cargo test']
    };
  }

  if (ecosystem === 'dotnet-nuget') {
    return {
      runtimeChecks: [{ name: '.NET SDK', probe: probeCommand('dotnet', ['--version']), required: true }],
      cacheChecks: [{ name: 'NuGet.Config present', ready: fs.existsSync(path.join(repoDir, 'NuGet.Config')), detail: 'Optional corporate NuGet feed' }],
      setupCommands: ['dotnet --version', 'dotnet restore && dotnet test']
    };
  }

  return {
    runtimeChecks: [{ name: 'Node.js (Remediator CLI)', probe: probeCommand('node', ['-v']), required: true }],
    cacheChecks: [],
    setupCommands: [
      '# 1. Install the target application runtime and verify it is on PATH',
      '# 2. Download/cache all project dependencies via internet or corporate mirror before starting the agent',
      '# 3. Run the existing baseline test suite to confirm a green starting point'
    ]
  };
}

/**
 * Runs Phase 0 Restricted-Environment Pre-Flight checks and writes
 * `.foss-remediator/ENV_PREPARATION_GUIDE.md` in strict GFM Markdown.
 */
export async function runEnvPreflight(repoDir, { writeGuide = true } = {}) {
  const absDir = path.resolve(repoDir);
  const det = await detectAdapter(absDir);
  // Pre-warm common CLI probes concurrently via non-blocking spawnAsync before reading results!
  const [gitProbe, nodeProbe] = await Promise.all([
    probeCommandAsync('git', ['--version']),
    probeCommandAsync('node', ['-v']),
    det.ecosystem === 'java-maven' || det.ecosystem === 'java-gradle'
      ? probeCommandAsync('java', ['-version'])
      : det.ecosystem === 'python-pip'
        ? probeCommandAsync('python', ['--version'])
        : Promise.resolve(null)
  ]);
  const ecoSpec = ecosystemPrepSteps(det.ecosystem, absDir);

  const devDrive = detectWindowsDevDrive(absDir);
  const acceleratorChecks = [];
  if (det.ecosystem === 'java-maven') {
    const hasMvnd = hasExecutableOnPath('mvnd');
    acceleratorChecks.push({
      name: 'SOTA Accelerator: Maven Daemon (mvnd)',
      status: hasMvnd ? 'PASS' : 'TIP',
      detail: hasMvnd ? 'mvnd detected (persistent JVM active)' : 'Optional: install mvnd for 30-60% faster repeated Maven runs'
    });
  } else if (det.ecosystem === 'node-npm') {
    const hasPnpm = hasExecutableOnPath('pnpm');
    const hasTsgo = hasExecutableOnPath('tsgo');
    acceleratorChecks.push({
      name: 'SOTA Accelerator: pnpm / tsgo',
      status: hasPnpm || hasTsgo ? 'PASS' : 'TIP',
      detail: `pnpm=${hasPnpm ? 'ready' : 'not installed'}, tsgo=${hasTsgo ? 'ready' : 'not installed'} (NODE_COMPILE_CACHE enabled automatically)`
    });
  } else if (det.ecosystem === 'python-pip') {
    const hasUv = hasExecutableOnPath('uv');
    acceleratorChecks.push({
      name: 'SOTA Accelerator: uv (Rust package manager)',
      status: hasUv ? 'PASS' : 'TIP',
      detail: hasUv ? 'uv detected (10-100x faster dependency sync)' : 'Optional: install uv & pytest-xdist for 3-100x faster Python loops'
    });
  } else if (det.ecosystem === 'rust-cargo') {
    const hasSccache = hasExecutableOnPath('sccache');
    const hasNextest = hasExecutableOnPath('cargo-nextest');
    const hasFastLinker = hasExecutableOnPath('mold') || hasExecutableOnPath('lld') || hasExecutableOnPath('ld.lld');
    acceleratorChecks.push({
      name: 'SOTA Accelerator: sccache / mold-lld / cargo-nextest',
      status: hasSccache && hasNextest ? 'PASS' : 'TIP',
      detail: `sccache=${hasSccache ? 'ready' : 'missing'}, fast-linker=${hasFastLinker ? 'ready' : 'missing'}, cargo-nextest=${hasNextest ? 'ready' : 'missing'}`
    });
  }
  if (devDrive.applicable) {
    acceleratorChecks.push({
      name: `Windows Storage I/O (${devDrive.driveLetter}: ${devDrive.fsType})`,
      status: devDrive.isDevDrive ? 'PASS' : 'TIP',
      detail: devDrive.isDevDrive
        ? 'Windows Dev Drive (ReFS) detected — optimal Defender Performance Mode & block cloning active'
        : 'Running on NTFS — consider a Windows 11 Dev Drive (ReFS) for FOSS_SCRATCH_DIR & package caches (25-40% faster I/O)'
    });
  }

  const checks = [
    { name: 'Node.js (Remediator Harness)', status: nodeProbe.available ? 'PASS' : 'MISSING', detail: nodeProbe.version || 'Install Node.js >= 20' },
    { name: 'Git CLI', status: gitProbe.available ? 'PASS' : 'MISSING', detail: gitProbe.version || 'Install Git >= 2.30' },
    ...ecoSpec.runtimeChecks.map((rc) => ({
      name: rc.name,
      status: rc.probe.available ? 'PASS' : rc.required ? 'MISSING' : 'WARN',
      detail: rc.probe.version || `Install ${rc.name} and add to PATH`
    })),
    ...ecoSpec.cacheChecks.map((cc) => ({
      name: cc.name,
      status: cc.ready ? 'PASS' : 'PREP_NEEDED',
      detail: cc.ready ? `Ready (${cc.detail})` : `Run dependency pre-warm step (${cc.detail})`
    })),
    ...acceleratorChecks,
    {
      name: 'Enterprise Catalog Overlay (FOSS_CATALOG_DIR)',
      status: process.env.FOSS_CATALOG_DIR && fs.existsSync(process.env.FOSS_CATALOG_DIR) ? 'PASS' : 'DEFAULT',
      detail: process.env.FOSS_CATALOG_DIR || 'Using built-in air-gapped catalogs (+ inline Trivy/OSV/CSV metadata)'
    }
  ];

  const missingRequired = checks.filter((c) => c.status === 'MISSING');
  const prepNeeded = checks.filter((c) => c.status === 'PREP_NEEDED');
  const ready = missingRequired.length === 0 && prepNeeded.length === 0;

  let guidePath = null;
  if (writeGuide) {
    const stateDir = getStateDir(absDir);
    fs.mkdirSync(stateDir, { recursive: true });
    guidePath = path.join(stateDir, 'ENV_PREPARATION_GUIDE.md');

    const md = [
      `# Environment Preparation & Restricted-Sandbox Pre-Flight Report`,
      '',
      `- **Generated At:** ${new Date().toISOString()}`,
      `- **Target Repository:** \`${absDir}\``,
      `- **Detected Ecosystem:** \`${det.ecosystem}\` (${det.metadata?.displayName || det.ecosystem})`,
      `- **Environment Status:** **${ready ? 'READY' : missingRequired.length > 0 ? 'ACTION REQUIRED (Missing Runtime)' : 'PREP RECOMMENDED (Warm Local Cache)'}**`,
      '',
      '## 1. Pre-Flight Readiness Matrix',
      '| Check | Status | Details |',
      '| :--- | :---: | :--- |',
      ...checks.map((c) => mdTableRow([c.name, `**${c.status}**`, c.detail])),
      '',
      '## 2. Environment Preparation Commands (Run Before Restricted Agent Session)',
      '',
      'In a restricted banking or sandboxed environment, complete runtime installation and library download/cache warming first (using your permitted internet access, corporate proxy, or internal Nexus/Artifactory mirror) so the AI remediation agent can run deterministic builds and tests cleanly without getting blocked on missing runtimes or dependencies:',
      '',
      '```bash',
      ...ecoSpec.setupCommands,
      '```',
      '',
      '## 3. Restricted / Corporate Network Checklist',
      '- **Corporate TLS Proxy & Root CA:** Export your bank root CA certificate (`NODE_EXTRA_CA_CERTS`, `PIP_CERT` / `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, or JDK `cacerts`) before downloading dependencies.',
      '- **Internal Package Mirrors:** Point Maven (`~/.m2/settings.xml`), npm (`.npmrc`), pip (`pip.conf`/`pip.ini`), Go (`GOPROXY`), or NuGet (`NuGet.Config`) to your approved Nexus/Artifactory mirror.',
      '- **Pre-Download Target Upgrade Versions:** When upgrading a library (Tracks C/D) in a sandboxed agent session without outbound internet, pre-fetch or ensure the approved target version is reachable in your local cache or corporate mirror.',
      '- **Air-Gapped CVE / EOL Metadata:** Point `FOSS_CATALOG_DIR` (or `.foss-remediator/`) to internal CVE/EOL JSON overlays, or feed CI-exported CSV / Trivy / OSV / CycloneDX / SARIF reports directly.',
      '- **Sonatype IQ Report Querying (Optional):** When the input CSV contains a `sonatype_iq_report` column, set `SONATYPE_IQ_USER` + `SONATYPE_IQ_PASSWORD` (Nexus IQ User Token) or `SONATYPE_IQ_TOKEN` for live REST API querying, or set `SONATYPE_IQ_CACHE_DIR` / `--iq-map` to query pre-downloaded IQ JSON exports offline.',
      '- **SDLC & Internal Confluence Alignment (`Agent.md` / `AGENTS.md`):** If your repository contains `Agent.md` / `AGENTS.md` referencing internal Confluence SDLC policies, run `foss_audit` (`action: "sdlc-context"`) or `cli.mjs sdlc-context`. Set `CONFLUENCE_PAT` (or `CONFLUENCE_USER` + `CONFLUENCE_API_TOKEN`), use a configured Confluence MCP server, or provide `CONFLUENCE_CACHE_DIR` / `--confluence-map` offline.',
      ''
    ].join('\n');

    fs.writeFileSync(guidePath, normalizeMarkdown(md), 'utf8');
  }

  return {
    ecosystem: det.ecosystem,
    ready,
    missingRequired: missingRequired.map((c) => c.name),
    prepNeeded: prepNeeded.map((c) => c.name),
    checks,
    setupCommands: ecoSpec.setupCommands,
    guidePath
  };
}
