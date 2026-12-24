# Deep Research: 2025–2026 SOTA Build & Test Speed Optimization Across All Toolchains

**Date:** 2026-12-24  
**Scope:** Java (Maven 3.9+/4 & Gradle 8/9), JavaScript/TypeScript (Node/npm/pnpm/yarn/Vitest/Jest/tsgo), Python (`uv`/pip/pytest-xdist), Go (1.24/1.25+), Rust (`cargo`/`sccache`/`mold`/`nextest`), .NET (9/10 MSBuild & MTP), Ruby (`bundler`/`bootsnap`/YJIT), PHP (`composer`/ParaTest/OPcache), plus OS/VM/Container/Git/Filesystem I/O & Hierarchical Concurrency Governance.  
**Hard Safety Invariant:** Every optimization documented here is **100% compliant with `GR-003` (zero test-skip shortcuts)**, **`GR-004` (sanitized env & `--ignore-scripts` / `--no-scripts` supply-chain hygiene)**, and **`STOP-003` (mandatory real native build + `testsExecuted >= 1`)**.

---

## 1. Executive Synthesis — The 6 Universal Laws of Build-Speed Engineering

Across every modern software ecosystem in 2025–2026, build acceleration no longer comes from buying bigger machines alone — it comes from **6 universal architectural levers** that compound multiplicatively (typically yielding **3× to 15×** wall-clock reductions on both single-repo runs and 100+ repo portfolios):

| # | Universal Lever | Core Mechanism | Typical Speedup | Safety Boundary (`GR-003` / `STOP-003`) |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **Work Avoidance (Incremental + Content-Addressed Build Caches)** | Avoid running `clean` on every pass; cache compiled modules/crates/tasks by input hash (`maven-build-cache-extension`, Gradle Build & Configuration Cache, `sccache`, `GOCACHE`, `NODE_COMPILE_CACHE`, `tsgo`/`--incremental`, `Bootsnap`). | **2×–10×** | Always run a clean/fresh build when removing dependencies (`Track B`), deleting classes, or changing packaging/resources. |
| **2** | **Two-Phase Warmup-Then-Offline Execution** | Warm dependency caches once (with fast-fail network caps & `< 2s` Nexus `403` streaming abort), then execute Tier 1/2/3 verification and OODA passes offline (`-o`, `--offline`, `--prefer-offline`, `--no-restore`, `uv sync --offline`). | **1.5×–4×** | Only enter offline mode after manifest changes are resolved/cached; switch back to online for newly bumped versions. |
| **3** | **2-Stage Verification Loop (Targeted Fast Inner OODA -> Full Certification Gate)** | During OODA repair iterations (Pass 1..3), build and test **only the affected module/package/test slice** (`-pl :mod -am`, `pytest tests/affected`, `go test ./pkg/affected`, `cargo nextest run -p crate`, `dotnet test --filter`). Once green, **always run the full repository test suite** before marking `prReady`. | **3×–12×** inner loop | **NEVER** skip tests (`-DskipTests`, `-x test`, `--passWithNoTests`) and **NEVER** mark `prReady` from a partial inner-loop pass (`STOP-003`). |
| **4** | **Hierarchical Thread-Budget Allocation (Zero `N × C` Oversubscription)** | In multi-repo portfolio mode, divide host/cgroup CPU cores cleanly across active workers: `innerThreads = max(1, floor(effectiveCores / activeRepoWorkers))`. Single-repo / tail-straggler runs claim full `1C`, while concurrent portfolio workers never trigger `12 × 16 = 192` thread thrashing or OOMKills. | **1.5×–3×** portfolio throughput | Must clamp to Linux cgroup v2 `cpu.max` / `memory.max` (Go 1.25+ does this natively; Maven/Gradle/Cargo/pytest require explicit flags). |
| **5** | **Fast-I/O Workspace, CoW Cloning & Antivirus/VM Isolation** | Relocate ephemeral build trees off slow cross-boundary VM host mounts (`9p`, `drvfs`, `cifs`, `smb`, `virtiofs`) onto VM-local `OverlayFS` / `ext4` / `xfs` / `tmpfs` (Linux) or **Windows 11 Dev Drive (ReFS + Block Cloning + Defender Performance Mode)**. Use **Git blobless bare mirrors** (`--filter=blob:none --bare --mirror`) + `git worktree` + `COPYFILE_FICLONE` reflinks. | **2×–8×** I/O-heavy repos (Node, Maven, Rust) | Persist SQLite ledgers safely (disable `mmap` on slow mounts; stage locally or store on durable local/mounted volume). |
| **6** | **Rust-Native / Native-Binary Toolchain Replacements** | Replace legacy single-threaded interpreters/linkers with drop-in native accelerators: **`uv`** (Python, 10–100× over `pip`), **`pnpm`** (Node, 3–5× over `npm`), **`mvnd`** (Maven daemon), **`mold`/`lld`** (Rust linker, 3–20×), **`cargo-nextest`** (1.5–3.5×), **`tsgo`/TypeScript 7** (8–12×), **`.NET 10` MTP**, **Ruby YJIT**, **PHP ParaTest + OPcache CLI**. | **2×–100×** per phase | Keep drop-in accelerators opt-in / auto-detected cleanly without mutating committed repository build files unless approved. |

---

## 2. Deep Toolchain-by-Toolchain SOTA Playbook (All 9 Ecosystems)

### 2.1 Java / Maven (`java-maven`) — Maven 3.9+ / Maven 4 / `mvnd`

Maven builds are dominated by four bottlenecks: (1) JVM startup & C2 JIT overhead on short-lived invocations, (2) conservative default resolver networking (`30-minute` HTTP read timeout, `5` download threads, snapshot metadata checks), (3) multi-module serial execution & Surefire per-class JVM forking, and (4) cross-process `~/.m2/repository` lock contention.

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **Persistent Daemon** | **`mvnd` (Maven Daemon)** — Quarkus-based resident JVM eliminates cold JVM startup, classloading, and JIT warmup across multi-pass Tier 1/2/3 & OODA builds. | **30–60%** faster on small/medium builds & repeated passes | Prefer repo `./mvnw` when custom Maven extensions/versions are pinned, or auto-detect `mvnd` when compatible (`FOSS_USE_MVND=auto`). |
| **Short-Lived JVM Startup** | `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"` (or `.mvn/jvm.config`) skips heavy C2 JIT compilation on short-lived `mvn` driver invocations. | **20–40%** faster JVM startup & lower CPU spike | Apply to the **Maven driver JVM** (and short builds); omit on massive 15m+ single-JVM builds where C2 eventually pays off. |
| **Resolver Fast-Fail & Parallel Fetch** | `-B -ntp -nsu -Daether.connector.basic.threads=16 -Daether.metadataResolver.threads=16 -Daether.connector.connectTimeout=15000 -Daether.transport.http.requestTimeout=45000 -Daether.transport.http.retryHandler.count=1` | Cuts cold-cache fetch **2–3×**; eliminates 30m Nexus hangs | Pair with `< 2s` streaming early-abort on HTTP `403` quarantine / `401` auth errors. |
| **Local Repo Concurrency Locks** | **Multi-JVM portfolio sharing `~/.m2`:** `-Daether.syncContext.named.factory=file-lock` + Split Local Repo (`-Daether.enhancedLocalRepository.split=true`).<br>**Single-JVM multi-threaded (`-T 1C`):** `-Daether.syncContext.named.factory=rwlock-local` (in-memory `ReentrantReadWriteLock`, zero `.locks` disk churn!). | Prevents `.m2` zip corruption in parallel runs; `rwlock-local` cuts Windows/NFS lock I/O | **CRITICAL:** Never use `rwlock-local` when 2+ concurrent Maven processes share one `~/.m2/repository`! Auto-select `rwlock-local` when `activeWorkers === 1` and `file-lock` when `activeWorkers > 1`. |
| **Reactor Parallelism** | `-T <innerBudget>` (where `innerBudget = max(1, floor(cores / activeWorkers))`, up to `1C` when running solo). | **2–4×** on multi-module reactors | **NEVER** pass `-T` to `dependency:tree` (interleaves stdout and corrupts tree parsing!). |
| **Work Avoidance & Build Cache** | **Avoid `clean`** on incremental OODA passes (`test` instead of `clean test`); adopt **`maven-build-cache-extension` (v1.3+)** for local/remote module output caching; set `<useIncrementalCompilation>true</useIncrementalCompilation>` on `maven-compiler-plugin` `3.13+`. | **40–85%** reduction on unchanged modules | Use `clean test` when removing dead dependencies (`Track B`) or changing shaded/generated bytecode so stale `.class` files cannot mask missing classes. |
| **Surefire Test Execution** | `-DforkCount=<innerBudget> -DreuseForks=true` (reuses Spring/JVM forks across test classes instead of booting a fresh JVM per class). | **2–5×** faster Spring Boot test suites | Watch for static mutable state in legacy tests; fall back to `forkCount=1` if shared-fork flakiness appears. |
| **Inner OODA vs. Certification** | Inner OODA: `-pl :<affectedModule> -am test -Dtest=<AffectedTest> -Dcheckstyle.skip=true -Dspotbugs.skip=true -Dpmd.skip=true -Dmaven.javadoc.skip=true` + `-o` (offline after warmup).<br>Final Gate: full reactor `test` with real `testsExecuted >= 1` + live `clm-maven-plugin:evaluate` post-rescan. | **5–15×** faster OODA repair iterations | **FORBIDDEN (`GR-003`):** `-DskipTests`, `-Dmaven.test.skip`, `-DfailIfNoTests=false`, and skipping `-DskipITs` on final certification. |

---

### 2.2 Java / Kotlin — Gradle (`java-gradle`) — Gradle 8.x / 9.x

Gradle 9 elevates **work avoidance** to a default architectural paradigm via the Configuration Cache:

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **Core SOTA Quartet** | `--configuration-cache --build-cache --parallel --max-workers=<innerBudget>` + `org.gradle.vfs.watch=true` (native filesystem watcher). | **50–90%** faster incremental & repeated builds | Gradle 9 makes Configuration Cache the preferred mode; gracefully retry without `--configuration-cache` if a legacy plugin fails serialization. |
| **Daemon Policy** | **Persistent runners & multi-pass Tier 1/2/3 remediation:** keep daemon **enabled** (warm JIT + VFS watch).<br>**1-shot disposable CI containers:** `--no-daemon`. | **30–50%** saved across Tier 1 -> Tier 2 -> Tier 3 passes | Always cap daemon heap (`org.gradle.jvmargs=-Xmx2g -XX:+UseParallelGC`) so portfolio workers don't OOM. |
| **Work Avoidance & Offline** | **Avoid `./gradlew clean test`** on inner passes (use `./gradlew test` + up-to-date checks); add `--offline` on post-warmup passes; set `maxParallelForks = <innerBudget>` for JUnit/Kotest. | **2–6×** faster multi-module Java/Kotlin repos | Run `--rerun-tasks` or `clean` only on final certification after dependency removals (`Track B`). Never pass `-x test` (`GR-003`). |
| **Shared Cache Mounts** | Persist `~/.gradle/caches` and `~/.gradle/wrapper` on VM-local fast storage (or Dev Drive); point remote build cache to internal Artifactory/S3/Develocity. | Eliminates cold dependency & wrapper downloads | Avoid sharing raw `~/.gradle/caches` across concurrent containers without Gradle's native file-locking support (Gradle 8.x+ lock manager). |

---

### 2.3 JavaScript / TypeScript (`node-npm`, `pnpm`, `yarn`)

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **Package Manager & CoW Store** | **`pnpm`**: content-addressable global store (`PNPM_STORE_PATH`) hardlinking/reflinking into `node_modules` via `pnpm install --frozen-lockfile --prefer-offline --ignore-scripts`.<br>**`npm`**: `npm ci --prefer-offline --no-audit --no-fund --ignore-scripts` (with `npm_config_fetch_retries=1`, `npm_config_fetch_timeout=30000`).<br>**`yarn`**: `yarn install --immutable --mode=skip-build`. | `pnpm` is **3–5×** faster than `npm` and cuts disk I/O **60–80%** | **Mandatory `GR-004` / Principle #14:** Always keep `--ignore-scripts` enabled by default when syncing untrusted target repos! |
| **Node.js Native V8 Compile Cache** | `NODE_COMPILE_CACHE=<fast-scratch>/node-compile-cache` (built into Node.js 22.8+/24+): caches V8 bytecode to disk across invocations. | **20–40%** faster CLI, Vitest, Jest, and bundler startups | Automatically bypassed when collecting V8 code coverage (safe, zero errors). |
| **TypeScript 7 (`tsgo`) & Decoupled Transpilers** | Adopt native Go-based **TypeScript 7 (`tsgo` / Project Corsa)** when available (**8–12×** faster type-checking with `goroutines`), or `tsc --incremental --build` + `esbuild`/`swc`/`oxc` transpilation running `tsc --noEmit` in parallel with unit tests. | **5–12×** faster TS build/typecheck stages | Never skip type-checking entirely on Track D major upgrades (breaking `.d.ts` signatures must fail the build!). |
| **Test Runner Parallelism** | **Vitest:** `vitest run --pool=threads --maxWorkers=<innerBudget>` (+ `fsModuleCache`, `--bail 1` in inner OODA).<br>**Jest:** `jest --maxWorkers=<innerBudget> --cache` (`--onlyChanged` in inner OODA).<br>**Node native:** `node --test --test-concurrency=<innerBudget>`. | **2–4×** faster; prevents container OOM thrashing | **NEVER** use `--passWithNoTests` (`GR-003`); verify `testsExecuted >= 1` (`STOP-003`). |

---

### 2.4 Python (`python-pip`, `uv`, `poetry`)

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **`uv` (Rust Drop-In Package Manager)** | Auto-detect **`uv`** (Astral): uses PubGrub resolution + global hardlink/CoW wheel cache (`UV_CACHE_DIR`): `uv sync --frozen --offline` or `uv pip install --offline --no-build-isolation` (online warmup -> offline passes). | **10×–100×** faster than `pip` + `virtualenv` | Respect corporate internal PyPI index (`UV_INDEX_URL` / `PIP_INDEX_URL` from `Agent.md`/Nexus, never leaking secrets `GR-004`). |
| **`pip` Hardening & Persistent `.venv`** | When `uv` is unavailable: `pip install --prefer-binary --no-input --disable-pip-version-check` backed by shared `PIP_CACHE_DIR` / internal wheelhouse. **Reuse the repo `.venv`** across Tier 1/2/3 passes instead of recreating it per CVE. | **2–5×** faster environment sync | Keep `.pyc` caches warm during multi-pass remediation; only set `PYTHONDONTWRITEBYTECODE=1` on ephemeral 1-shot read-only runs. |
| **Parallel & Selective `pytest`** | **`pytest-xdist`:** `pytest -n <innerBudget> --dist=worksteal` (dynamic work-stealing eliminates slow long-tail workers; use `--dist=loadscope` for expensive module/class DB fixtures).<br>**Inner OODA:** `pytest --lf --ff -x` or `pytest-testmon` (runs only tests affected by modified lines). | **2–8×** faster full suites; **5–20×** faster inner OODA loops | Always run full `pytest` (without `-k`/`testmon`) for final tier certification; **NEVER** accept `python -m compileall` (`STOP-003`). |

---

### 2.5 Go (`go-mod`) — Go 1.24 / 1.25+

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **Container-Aware `GOMAXPROCS` (Go 1.25+)** | Go 1.25 natively reads Linux `cgroup` CPU quotas and dynamically adjusts `GOMAXPROCS` (eliminating container CPU throttling). On Go `< 1.25` or multi-repo portfolio mode, explicitly set `GOMAXPROCS=<innerBudget>`. | Eliminates **20–50%** cgroup context-switch overhead | Always budget `GOMAXPROCS` + `-p <innerBudget>` together under portfolio concurrency. |
| **Shared `GOCACHE` & `GOMODCACHE`** | Mount `GOCACHE` and `GOMODCACHE` on VM-local fast storage (`ext4`/`overlay`/`Dev Drive`). Go's native content-addressed build & test cache skips unchanged packages automatically. | **3–10×** faster incremental builds & test runs | For final verification of affected packages, pass `-count=1` on modified/calling packages so tests genuinely execute (`STOP-003`: `testsExecuted >= 1`). |
| **Module Proxy & Parallel Testing** | Internal Nexus/Athens `GOPROXY` (+ `GOSUMDB=off` in air-gapped networks); `go test -p <innerBudget> -parallel <innerBudget> ./...`; reserve `-race` for targeted concurrency packages or final gate if full-repo `-race` dominates runtime. | **2–4×** faster resolution & test execution | **NEVER** pass `go test -skip .*` (`GR-003`). |

---

### 2.6 Rust (`rust-cargo`)

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **`sccache` + `CARGO_INCREMENTAL=0`** | Wrap `rustc` with **`RUSTC_WRAPPER=sccache`** (local disk or shared S3/Redis cache). **CRITICAL:** Set **`CARGO_INCREMENTAL=0`** whenever `sccache` is active (`CARGO_INCREMENTAL=1` emits stateful local `.rcgu.o` files that `sccache` cannot cache!). | **50–80%** compile-time reduction on CI & multi-repo runs | Keep `CARGO_INCREMENTAL=1` ONLY for solo local dev without `sccache`. |
| **High-Speed Linkers (`mold` / `lld`)** | Linux: `RUSTFLAGS="-C link-arg=-fuse-ld=mold"` (fallback `lld`). Windows/macOS: `lld`. | **3–10×** faster linking vs. `lld`, **up to 20×** vs. GNU `ld` | Auto-detect `mold` / `lld` on `PATH` before injecting `RUSTFLAGS` so builds never fail on minimal hosts. |
| **`cargo-nextest`** | Replace `cargo test` with **`cargo nextest run -j <innerBudget>`** (process-per-test isolation + long-pole scheduling). | **1.5–3.5×** faster workspace test suites | Fallback cleanly to `cargo test -j <innerBudget>` when `cargo-nextest` is not installed (note: doctests still need `cargo test --doc` if present). |
| **Sparse Index & Target Isolation** | Use Cargo sparse HTTP index (default since Cargo 1.70), `--locked --offline` after warmup, shared `CARGO_HOME`, and **per-worktree `CARGO_TARGET_DIR`** (paired with `sccache`) to avoid `.cargo-lock` stalls. | Cuts registry index fetch from minutes to **< 2s** | Sharing one `CARGO_TARGET_DIR` across concurrent worktrees serializes on Cargo's directory lock — share `sccache`, not `target/`. |

---

### 2.7 .NET / C# (`dotnet-nuget`) — .NET 9 / 10

| Optimization Layer | SOTA Technique & Exact Flags / Configuration | Measured Impact | Gotchas & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **3-Phase Decoupled Pipeline** | Eliminate redundant implicit restores & rebuilds:<br>1. `dotnet restore --locked-mode -v m` (benefits from .NET 9's rewritten fast NuGet graph resolver + `Directory.Packages.props` Central Package Management)<br>2. `dotnet build -m:<innerBudget> --no-restore --nologo`<br>3. `dotnet test --no-build --no-restore --nologo --verbosity minimal` | **25–50%** faster multi-project solutions | Always pass `--no-restore` only after dependencies have been restored for the current manifest edit; omit `--locked-mode` if repo has no `packages.lock.json`. |
| **Microsoft Testing Platform (MTP)** | Native in **.NET 10** (and opt-in in .NET 9): compiles test projects into direct standalone executables, bypassing legacy `vstest.console.exe` IPC/AppDomain startup overhead. | **30–60%** faster test startup latency | Keep `testsExecuted >= 1` parsing compatible with both VSTest (`Passed! - Failed: 0, Passed: N`) and MTP summary outputs (`STOP-003`). |
| **MSBuild Node Reuse & Env Hygiene** | Always export `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`, `DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1`, and shared `NUGET_PACKAGES` on fast storage. On ephemeral CI containers, pass `/p:UseSharedCompilation=false /nr:false` to prevent lingering `VBCSCompiler` file locks. | Prevents CI hangs, file locks & telemetry delays | Use `--blame-hang-timeout 5m` on test runs prone to deadlocks. |

---

### 2.8 Ruby (`ruby-bundler`) & 2.9 PHP (`php-composer`)

| Ecosystem | SOTA Acceleration Stack | Measured Impact | Safety & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| **Ruby (`ruby-bundler`)** | `bundle install --jobs=<innerBudget> --local` (or `--frozen` with shared `BUNDLE_PATH` + `--no-document`); enable **`RUBY_YJIT_ENABLE=1`** (or Ruby 4.0 ZJIT); enable **`Bootsnap`** (`require` + YAML + bytecode cache); run **`parallel_tests` / `turbo_tests`** (`-n <innerBudget>`) and `rspec --fail-fast` during inner OODA. | **2–4×** faster Rails/RSpec test runs & sub-second boot | Ensure separate test DB schemas per `parallel_tests` worker (`TEST_ENV_NUMBER`); run full RSpec/Minitest on final gate (`STOP-003`). |
| **PHP (`php-composer`)** | `composer install --no-interaction --prefer-dist --no-progress --optimize-autoloader --no-scripts` backed by shared `COMPOSER_CACHE_DIR` & `COMPOSER_MEMORY_LIMIT=-1`; run **`vendor/bin/paratest -p <innerBudget>`** for parallel PHPUnit; enable **OPcache CLI** (`php -d opcache.enable_cli=1 -d opcache.jit=tracing`). | **2–5×** faster Composer installs & PHPUnit suites | `--no-scripts` enforces `GR-004` supply-chain hygiene on untrusted repos; verify `testsExecuted >= 1` (`STOP-003`). |

---

## 3. Cross-Cutting OS, VM, Filesystem & Git I/O Acceleration

In real banking engineering environments (Hyper-V VMs, WSL2, corporate Windows laptops with EDR/Defender, and Docker CI runners), **filesystem & Git I/O routinely account for 40–70% of total build time**:

| Environment | Primary Bottleneck | SOTA Mitigation |
| :--- | :--- | :--- |
| **Windows 10/11 Workstations & Self-Hosted Runners** | Real-time Windows Defender / EDR scanning on tens of thousands of tiny files (`node_modules`, `.m2`, `target/`, `.venv`) + NTFS metadata locking. | Provision a **Windows 11 Dev Drive (ReFS)** with **Microsoft Defender Performance Mode** (asynchronous trust scanning + ReFS block cloning — **25–40%** faster `git clone`, `npm ci`, `mvn test`, `cargo build`). Place `FOSS_SCRATCH_DIR`, `.m2`, `PNPM_STORE_PATH`, `UV_CACHE_DIR`, `GOCACHE`, `NUGET_PACKAGES`, and `CARGO_HOME` on the Dev Drive. |
| **Hyper-V VMs / WSL2 / Docker Containers** | Cross-boundary host mounts (`9p`, `drvfs`, `cifs`, `smb`, `virtiofs`) incur **10–50×** higher `stat()`/`open()` latency than VM-local storage; `os.freemem()` ignores Linux reclaimable page cache; containers hit OOMKill (exit `137`) if ignoring cgroup v2 `memory.max`. | Automatically relocate ephemeral build workspaces off slow mounts onto VM-local **`OverlayFS` / `ext4` / `xfs`** (`/var/tmp` or `tmpfs` if `>= 4 GB` free) via `runtime-context.mjs`; measure Linux `/proc/meminfo` `MemAvailable` + cgroup v2 `memory.max`/`cpu.max`; disable SQLite `mmap_size = 0` on slow host mounts. |
| **Git Repository Acquisition (Portfolio Scale)** | Repeated full clones of 100+ enterprise repositories saturate corporate Git servers and disk bandwidth. | Maintain a persistent **blobless bare mirror pool** (`git clone --filter=blob:none --bare --mirror`, `--mirror-dir`), attach isolated branch worktrees via **`git worktree add`** (anchored on `main`), use `COPYFILE_FICLONE` reflinks where supported (probed once per mount pair), and run speculative background cloning overlapped with Wave 0 CPU builds. |

---

## 4. Guardrail Compatibility Boundary (`GR-003` & `STOP-003` Safe vs. Forbidden)

Build speed optimizations MUST **never** compromise verification integrity:

| **PERMITTED SOTA Accelerators (`GR-003` / `STOP-003` Safe)** | **STRICTLY FORBIDDEN Shortcuts (Hard-Blocked by `GR-003` / `STOP-003`)** |
| :--- | :--- |
| Content-addressed build & compilation caches (`maven-build-cache-extension`, Gradle `--build-cache`/`--configuration-cache`, `sccache`, `GOCACHE`, `NODE_COMPILE_CACHE`) | Skipping test execution (`-DskipTests`, `-Dmaven.test.skip=true`, `-DfailIfNoTests=false`, `gradle -x test`, `--skip-tests`, `--passWithNoTests`, `go test -skip`) |
| Persistent daemons & fast native drop-ins (`mvnd`, `uv`, `pnpm`, `mold`/`lld`, `cargo-nextest`, `tsgo`, `.NET 10` MTP, `Bootsnap`/YJIT, `ParaTest`/OPcache) | Substituting syntax-only checks (`python -m compileall`, `mvn compile`, `cargo check` alone) as remediation verification (`testsExecuted === 0`) |
| Skipping **non-test** static style plugins (`checkstyle`, `spotbugs`, `pmd`, `javadoc`) on intermediate OODA repair trials only | Skipping integration tests (`-DskipITs`) or Git hooks (`--no-verify`, `git commit -n`) on final certification passes |
| Two-phase warmup followed by offline verification (`-o`, `--offline`, `--prefer-offline`, `--no-restore`, `--no-build`) | Reading stale cached Sonatype IQ REST reports for **post-remediation** clearance (post-fix scan MUST execute live `clm-maven-plugin:evaluate` / `nexus-iq-cli`) |
| Targeted inner-OODA module/test loops (`-pl :mod -am`, `pytest --lf`, `dotnet test --filter`) **followed by mandatory full-suite certification** | Marking any tier `prReady: true` when only a partial inner-loop slice ran or when the final build failed / executed `0` tests |
| Hierarchical thread budgeting (`floor(effectiveCores / activeWorkers)`), Surefire `reuseForks=true`, `pytest-xdist --dist=worksteal`, Dev Drive / OverlayFS fast scratch | Disabling `--ignore-scripts` / `--no-scripts` or leaking `GR-004` secrets into child build environments |

---

## 5. Implementation Alignment Matrix (`harness/lib/build-accelerator.mjs` + Adapters + Standalone Kit)

| Capability | Current Repo Implementation Status | Module(s) |
| :--- | :--- | :--- |
| **Hyper-V / OverlayFS / cgroup v2 / Thread Budgeting + Windows Dev Drive Probe** | **Implemented** — Linux `/proc/meminfo` `MemAvailable`, cgroup v2 clamping, automatic VM-local scratch relocation, `COPYFILE_FICLONE` probe, `computePerWorkerThreadBudget`, and Windows ReFS Dev Drive detection in pre-flight. | `harness/lib/runtime-context.mjs`, `harness/lib/build-accelerator.mjs`, `harness/lib/env-preflight.mjs` |
| **Maven 3.9+ Fast-Fail, `rwlock-local` vs. `file-lock`, `MAVEN_OPTS` C1 JIT, Surefire `reuseForks`, `mvnd`, Offline `-o`** | **Implemented** — Auto-selects `rwlock-local` solo vs. `file-lock` + Split Local Repo multi-JVM; injects `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"` on short driver runs; enables Surefire `-DreuseForks=true` & bounded `-DforkCount`; supports `-o` offline post-warmup & `mvnd`; strips `-DskipITs` from `skipQualityPlugins` (`GR-003`). | `harness/lib/build-accelerator.mjs`, `adapters/java-maven/adapter.mjs` |
| **Node / npm / pnpm / `NODE_COMPILE_CACHE` / Vitest & Jest `--maxWorkers` / `tsgo`** | **Implemented** — Auto-exports `NODE_COMPILE_CACHE` in fast scratch dir, detects `pnpm` & `tsgo`, keeps `--ignore-scripts` + `--prefer-offline --no-audit --no-fund`, and bounds Vitest/Jest `--maxWorkers=<budget>`. | `harness/lib/build-accelerator.mjs`, `adapters/node-npm/adapter.mjs` |
| **Python / `uv` / `pytest-xdist` Workstealing** | **Implemented** — Auto-detects `uv` (`10–100×` sync) + `.venv` `pytest-xdist` (`-n <budget> --dist=worksteal` when `budget > 1`), disables pip version check noise, reuses `.venv`. | `harness/lib/build-accelerator.mjs`, `adapters/python-pip/adapter.mjs` |
| **.NET 9/10 Decoupled Flags, `-m:<budget>`, Telemetry Opt-Out & MTP Parsing** | **Implemented** — Exports `DOTNET_CLI_TELEMETRY_OPTOUT=1`/`DOTNET_NOLOGO=1`/`DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1`, passes `-m:<budget>`, supports `--no-restore`/`--no-build`/`ephemeralCi` (`/nr:false /p:UseSharedCompilation=false`), detects `global.json` MTP & `packages.lock.json`, and parses both VSTest and .NET 10 MTP test counts (`STOP-003`). | `harness/lib/build-accelerator.mjs`, `adapters/dotnet-nuget/adapter.mjs` |
| **Gradle 8/9, Go, Rust (`sccache`/`mold`/`nextest`), Ruby (YJIT), PHP (`ParaTest`)** | **Implemented** — Generic adapter automatically applies Gradle `--build-cache --configuration-cache --parallel --max-workers=<budget>`, Go `GOMAXPROCS` + `-p`/`-parallel`, Rust `RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0` + `mold`/`lld` + `cargo-nextest` + sparse index + `--locked`, Ruby `RUBY_YJIT_ENABLE=1`, and PHP `vendor/bin/paratest -p <budget>` + `COMPOSER_MEMORY_LIMIT=-1` behind a hard `GR-003` assertion. | `harness/lib/build-accelerator.mjs`, `harness/lib/generic-adapter.mjs` |
| **Standalone `opencode-kit` SOTA Build Environment** | **Implemented** — `lite-gate.mjs` injects `NODE_COMPILE_CACHE`, `MAVEN_OPTS` (`TieredStopAtLevel=1`), `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `PIP_DISABLE_PIP_VERSION_CHECK=1`, `RUBY_YJIT_ENABLE=1`, and `COMPOSER_MEMORY_LIMIT=-1` atop `buildSanitizedEnv()` with zero external dependencies. | `packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-gate.mjs` |
| **Git Blobless Bare Mirror Pool & Worktrees** | **Implemented** — `git clone --bare --filter=blob:none` with `--mirror` fallback, per-mirror mutex, `git worktree add`, and 24-slot async `COPYFILE_FICLONE` copy pool. | `harness/lib/repo-manager.mjs` |
