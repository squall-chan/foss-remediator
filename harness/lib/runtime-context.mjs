import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SLOW_HOST_FS_TYPES = new Set([
  '9p',
  'drvfs',
  'cifs',
  'smb',
  'smb2',
  'smb3',
  'nfs',
  'nfs4',
  'fuse.sshfs',
  'fuse.osxfs',
  'fuse.grpcfuse',
  'virtiofs'
]);

const LOW_LATENCY_LOCAL_FS_TYPES = new Set([
  'overlay',
  'overlayfs',
  'tmpfs',
  'ext4',
  'ext3',
  'xfs',
  'btrfs',
  'zfs',
  'apfs',
  'ntfs',
  'refs'
]);

let cachedStaticTopology = null;
let cachedMounts = null;
let cachedMountsAt = 0;
let cachedHeadroom = null;
let cachedHeadroomAt = 0;
const ficloneSupportCache = new Map();

function readFileSafe(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

/**
 * Parses `/proc/mounts` into `{ mountPoint, fsType, options }` sorted longest-prefix first.
 */
export function parseProcMounts(procMountsText = null) {
  const raw = procMountsText != null ? String(procMountsText) : readFileSafe('/proc/mounts');
  if (!raw) return [];
  const entries = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 4) continue;
    const mountPoint = parts[1].replace(/\\040/g, ' ').replace(/\\011/g, '\t');
    const fsType = parts[2].toLowerCase();
    const options = parts[3];
    entries.push({ device: parts[0], mountPoint, fsType, options });
  }
  entries.sort((a, b) => b.mountPoint.length - a.mountPoint.length);
  return entries;
}

function getCachedMounts(procMountsText = null) {
  if (procMountsText != null) return parseProcMounts(procMountsText);
  const now = Date.now();
  if (cachedMounts && now - cachedMountsAt < 30_000) return cachedMounts;
  cachedMounts = parseProcMounts();
  cachedMountsAt = now;
  return cachedMounts;
}

function resolvePlatformPath(targetPath, platform, fallback = '/') {
  if (platform === 'linux' && process.platform === 'win32') {
    return path.posix.resolve(String(targetPath || fallback).replace(/\\/g, '/'));
  }
  return path.resolve(targetPath || process.cwd());
}

/**
 * Classifies a filesystem path by inspecting its backing mount fstype (`overlay`, `tmpfs`, `ext4`
 * vs Hyper-V / VM host mounts `9p`, `drvfs`, `cifs`, `smb`, `virtiofs`).
 */
export function classifyPathStorage(targetPath, { procMountsText = null, platform = process.platform } = {}) {
  const abs = resolvePlatformPath(targetPath, platform, '/');
  if (platform !== 'linux') {
    const isUnc = platform === 'win32' && abs.startsWith('\\\\');
    return {
      path: abs,
      mountPoint: path.parse(abs).root,
      fsType: isUnc ? 'smb' : platform === 'darwin' ? 'apfs' : 'ntfs',
      tier: isUnc ? 'SLOW_HOST_MOUNT' : 'LOW_LATENCY_LOCAL',
      isOverlayFs: false,
      isSlowHostMount: isUnc,
      isTmpfs: false
    };
  }

  const mounts = getCachedMounts(procMountsText);
  let matched = null;
  for (const m of mounts) {
    if (m.mountPoint === '/' || abs === m.mountPoint || abs.startsWith(m.mountPoint.endsWith('/') ? m.mountPoint : `${m.mountPoint}/`)) {
      matched = m;
      break;
    }
  }
  const fsType = matched?.fsType || 'unknown';
  const isSlowHostMount = SLOW_HOST_FS_TYPES.has(fsType);
  const isOverlayFs = fsType === 'overlay' || fsType === 'overlayfs';
  const isTmpfs = fsType === 'tmpfs';
  const tier = isSlowHostMount
    ? 'SLOW_HOST_MOUNT'
    : LOW_LATENCY_LOCAL_FS_TYPES.has(fsType)
      ? 'LOW_LATENCY_LOCAL'
      : 'UNKNOWN';

  return {
    path: abs,
    mountPoint: matched?.mountPoint || '/',
    fsType,
    options: matched?.options || '',
    tier,
    isOverlayFs,
    isSlowHostMount,
    isTmpfs
  };
}

/**
 * Parses `/proc/meminfo` (`MemTotal`, `MemFree`, `MemAvailable`, `Buffers`, `Cached`, `SReclaimable`)
 * so Linux/Hyper-V VMs measure true reclaimable memory instead of `os.freemem()` raw `MemFree`.
 */
export function parseProcMeminfo(meminfoText = null) {
  const raw = meminfoText != null ? String(meminfoText) : readFileSafe('/proc/meminfo');
  if (!raw) return null;
  const out = {};
  for (const line of raw.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z0-9_()]+):\s+(\d+)\s*kB/i);
    if (m) out[m[1]] = Math.round(Number(m[2]) / 1024); // MB
  }
  if (out.MemTotal == null) return null;
  const derivedAvail =
    out.MemAvailable ??
    (out.MemFree || 0) + (out.Buffers || 0) + (out.Cached || 0) + (out.SReclaimable || 0);
  return {
    totalMemMb: out.MemTotal,
    memFreeMb: out.MemFree ?? 0,
    memAvailableMb: Math.min(out.MemTotal, Math.max(out.MemFree ?? 0, derivedAvail)),
    cachedMb: (out.Buffers || 0) + (out.Cached || 0) + (out.SReclaimable || 0)
  };
}

/**
 * Reads Linux cgroup v2 (`memory.max`, `memory.current`, `memory.stat`, `cpu.max`) with cgroup v1 fallback.
 * Accepts an optional `fsReader` callback for deterministic unit testing.
 */
export function readCgroupLimits({ fsReader = readFileSafe, platform = process.platform } = {}) {
  if (platform !== 'linux') return { cgroupVersion: null, memLimitMb: null, memAvailableMb: null, cpuQuotaCores: null };

  // cgroup v2
  const v2MemMax = fsReader('/sys/fs/cgroup/memory.max');
  const v2MemCur = fsReader('/sys/fs/cgroup/memory.current');
  const v2CpuMax = fsReader('/sys/fs/cgroup/cpu.max');

  if (v2MemMax != null || v2CpuMax != null) {
    let memLimitMb = null;
    let memAvailableMb = null;
    if (v2MemMax && v2MemMax.trim() !== 'max' && /^\d+$/.test(v2MemMax.trim())) {
      const maxBytes = Number(v2MemMax.trim());
      if (Number.isFinite(maxBytes) && maxBytes > 0 && maxBytes < 1e15) {
        memLimitMb = Math.round(maxBytes / (1024 * 1024));
        const curBytes = v2MemCur && /^\d+$/.test(v2MemCur.trim()) ? Number(v2MemCur.trim()) : 0;
        const statRaw = fsReader('/sys/fs/cgroup/memory.stat') || '';
        const inactiveFileMatch = statRaw.match(/^inactive_file\s+(\d+)/m);
        const reclaimableBytes = inactiveFileMatch ? Number(inactiveFileMatch[1]) : 0;
        const workingSetBytes = Math.max(0, curBytes - reclaimableBytes);
        memAvailableMb = Math.max(0, Math.round((maxBytes - workingSetBytes) / (1024 * 1024)));
      }
    }

    let cpuQuotaCores = null;
    if (v2CpuMax) {
      const parts = v2CpuMax.trim().split(/\s+/);
      if (parts.length >= 2 && parts[0] !== 'max') {
        const quota = Number(parts[0]);
        const period = Number(parts[1]);
        if (quota > 0 && period > 0) {
          cpuQuotaCores = Math.max(1, Math.floor(quota / period));
        }
      }
    }

    return { cgroupVersion: 2, memLimitMb, memAvailableMb, cpuQuotaCores };
  }

  // cgroup v1 fallback
  const v1MemLimit = fsReader('/sys/fs/cgroup/memory/memory.limit_in_bytes');
  const v1MemUsage = fsReader('/sys/fs/cgroup/memory/memory.usage_in_bytes');
  const v1CpuQuota = fsReader('/sys/fs/cgroup/cpu/cpu.cfs_quota_us');
  const v1CpuPeriod = fsReader('/sys/fs/cgroup/cpu/cpu.cfs_period_us');

  let memLimitMb = null;
  let memAvailableMb = null;
  if (v1MemLimit && /^\d+$/.test(v1MemLimit.trim())) {
    const lim = Number(v1MemLimit.trim());
    if (lim > 0 && lim < 1e14) {
      memLimitMb = Math.round(lim / (1024 * 1024));
      const use = v1MemUsage && /^\d+$/.test(v1MemUsage.trim()) ? Number(v1MemUsage.trim()) : 0;
      memAvailableMb = Math.max(0, Math.round((lim - use) / (1024 * 1024)));
    }
  }
  let cpuQuotaCores = null;
  if (v1CpuQuota && v1CpuPeriod) {
    const q = Number(v1CpuQuota.trim());
    const p = Number(v1CpuPeriod.trim());
    if (q > 0 && p > 0) cpuQuotaCores = Math.max(1, Math.floor(q / p));
  }
  return {
    cgroupVersion: memLimitMb != null || cpuQuotaCores != null ? 1 : null,
    memLimitMb,
    memAvailableMb,
    cpuQuotaCores
  };
}

/**
 * Probes virtualization & container topology (Hyper-V VM, WSL2, Docker/Podman, OverlayFS root).
 */
export function detectVirtualizationTopology({
  fsReader = readFileSafe,
  existsFn = (p) => fs.existsSync(p),
  platform = process.platform,
  procMountsText = null
} = {}) {
  const useCache = fsReader === readFileSafe && platform === process.platform && procMountsText == null;
  if (useCache && cachedStaticTopology) return cachedStaticTopology;

  let isHyperV = false;
  let isWsl2 = false;
  let isContainer = false;
  let hypervisorName = null;

  if (platform === 'linux') {
    const sysVendor = (fsReader('/sys/class/dmi/id/sys_vendor') || '').trim();
    const productName = (fsReader('/sys/class/dmi/id/product_name') || '').trim();
    const procVersion = (fsReader('/proc/version') || '').trim();
    const cpuinfo = fsReader('/proc/cpuinfo') || '';

    if (/microsoft-standard-wsl2|wsl2/i.test(procVersion)) {
      isWsl2 = true;
      isHyperV = true;
      hypervisorName = 'Hyper-V (WSL2)';
    } else if (/microsoft corporation/i.test(sysVendor) && /virtual machine/i.test(productName)) {
      isHyperV = true;
      hypervisorName = 'Hyper-V VM';
    } else if (/\bhypervisor\b/i.test(cpuinfo)) {
      hypervisorName = sysVendor || 'VM';
    }

    if (existsFn('/.dockerenv') || existsFn('/run/.containerenv')) {
      isContainer = true;
    } else {
      const cgroupText = fsReader('/proc/1/cgroup') || '';
      if (/docker|kubepods|containerd|podman|lxc/i.test(cgroupText)) {
        isContainer = true;
      }
    }
  }

  const rootStorage = classifyPathStorage(platform === 'linux' ? '/' : process.cwd(), { procMountsText, platform });
  const tmpStorage = classifyPathStorage(os.tmpdir(), { procMountsText, platform });
  const cgroup = readCgroupLimits({ fsReader, platform });

  const topo = {
    platform,
    isHyperV,
    isWsl2,
    isContainer,
    hypervisorName,
    cgroupVersion: cgroup.cgroupVersion,
    rootFsType: rootStorage.fsType,
    rootIsOverlayFs: rootStorage.isOverlayFs,
    tmpFsType: tmpStorage.fsType,
    tmpIsTmpfs: tmpStorage.isTmpfs
  };
  if (useCache) cachedStaticTopology = topo;
  return topo;
}

/**
 * Samples true live CPU & memory headroom (1s TTL cache on real hosts):
 * - On Linux / Hyper-V VMs: uses `/proc/meminfo` `MemAvailable` (including reclaimable Page Cache!)
 *   instead of raw `os.freemem()`, preventing false throttling to 1 worker after Wave 0!
 * - Inside cgroup v2/v1 containers: clamps CPU cores & memory strictly to cgroup `memory.max`/`cpu.max`
 *   so workers never trigger container OOMKills (exit 137).
 * - Caps `loadAvg1m` penalty under heavy I/O wait so OverlayFS/Git disk I/O does not collapse CPU slots.
 */
export function probeRuntimeHeadroom({
  platform = process.platform,
  fsReader = readFileSafe,
  osAdapter = os,
  bypassCache = false
} = {}) {
  const isDefault = platform === process.platform && fsReader === readFileSafe && osAdapter === os;
  const now = Date.now();
  if (isDefault && !bypassCache && cachedHeadroom && now - cachedHeadroomAt < 1000) {
    return cachedHeadroom;
  }

  const hostCpus =
    typeof osAdapter.availableParallelism === 'function'
      ? osAdapter.availableParallelism()
      : osAdapter.cpus?.()?.length || 2;
  const hostTotalMemMb = Math.round((osAdapter.totalmem?.() || 4096 * 1024 * 1024) / (1024 * 1024));
  const hostFreeMemMb = Math.round((osAdapter.freemem?.() || 2048 * 1024 * 1024) / (1024 * 1024));
  const rawLoad1m = osAdapter.loadavg?.()?.[0] || 0;

  let cpuCount = Math.max(1, Number(hostCpus) || 2);
  let totalMemMb = Math.max(512, hostTotalMemMb);
  let freeMemMb = Math.max(0, hostFreeMemMb);
  let memSource = 'os.freemem';
  let cgroupClamped = false;

  if (platform === 'linux') {
    const meminfo = parseProcMeminfo(fsReader('/proc/meminfo'));
    if (meminfo) {
      totalMemMb = meminfo.totalMemMb;
      freeMemMb = meminfo.memAvailableMb;
      memSource = 'proc.MemAvailable';
    }
    const cg = readCgroupLimits({ fsReader, platform });
    if (cg.memLimitMb != null && cg.memLimitMb < totalMemMb) {
      totalMemMb = cg.memLimitMb;
      freeMemMb = Math.min(freeMemMb, cg.memAvailableMb ?? freeMemMb);
      memSource = `cgroup-v${cg.cgroupVersion}`;
      cgroupClamped = true;
    }
    if (cg.cpuQuotaCores != null && cg.cpuQuotaCores < cpuCount) {
      cpuCount = cg.cpuQuotaCores;
      cgroupClamped = true;
    }
  }

  // On Linux/Hyper-V VMs, `loadAvg1m` counts uninterruptible D-state disk I/O wait; cap penalty at 50% of cores
  // so Git/OverlayFS I/O bursts never falsely serialize CPU builds down to 1 worker.
  const effectiveLoadAvg1m = platform === 'linux' ? Math.min(rawLoad1m, cpuCount * 0.5) : rawLoad1m;

  const sample = {
    cpuCount,
    totalMemMb,
    freeMemMb,
    loadAvg1m: effectiveLoadAvg1m,
    rawLoadAvg1m: rawLoad1m,
    memSource,
    cgroupClamped
  };

  if (isDefault) {
    cachedHeadroom = sample;
    cachedHeadroomAt = now;
  }
  return sample;
}

/**
 * Context-aware ephemeral workspace & scratch placement resolver for Hyper-V VMs / Containers / OverlayFS:
 * - If `explicitWorkRoot` or `FOSS_SCRATCH_DIR` is supplied, honors it directly.
 * - If `fallbackDir` (e.g. `<dataDir>/workspaces` or `<outDir>/workspaces`) sits on a slow cross-boundary
 *   host mount (`9p`, `drvfs`, `cifs`, `smb`, `virtiofs`), automatically routes ephemeral build workspaces
 *   onto the fastest writable VM-local tier (`overlay` upperdir / VM-local `ext4` `/var/tmp` / `os.tmpdir()`)
 *   to exploit low OverlayFS/local-VHDX I/O latency!
 * - Also returns `sqlitePlacement` guidance (`DIRECT_LOCAL` vs `STAGE_LOCAL_SYNC_PERSISTENT` / `mmapDisabled`).
 */
export function resolveContextAwarePaths({
  explicitWorkRoot = null,
  fallbackWorkRoot = null,
  persistentDir = null,
  dbPath = null,
  env = process.env,
  procMountsText = null,
  platform = process.platform,
  fsReader = readFileSafe,
  existsFn = (p) => fs.existsSync(p),
  statfsFn = (p) => (typeof fs.statfsSync === 'function' ? fs.statfsSync(p) : null)
} = {}) {
  const topology = detectVirtualizationTopology({ fsReader, existsFn, platform, procMountsText });
  const pLib = platform === 'linux' && process.platform === 'win32' ? path.posix : path;
  const persistentTarget = persistentDir || (dbPath ? pLib.dirname(resolvePlatformPath(dbPath, platform, '/')) : process.cwd());
  const persistentStorage = classifyPathStorage(persistentTarget, { procMountsText, platform });

  let workRoot = explicitWorkRoot
    ? resolvePlatformPath(explicitWorkRoot, platform, '/')
    : env.FOSS_SCRATCH_DIR
      ? pLib.join(resolvePlatformPath(env.FOSS_SCRATCH_DIR, platform, '/'), 'workspaces')
      : fallbackWorkRoot
        ? resolvePlatformPath(fallbackWorkRoot, platform, '/')
        : resolvePlatformPath('.foss-remediator/workspaces', platform, '/');

  let workRootStorage = classifyPathStorage(workRoot, { procMountsText, platform });
  let autoRelocatedWorkRoot = false;
  let relocationReason = null;

  // Auto-relocate ephemeral build workspaces off slow Hyper-V host mounts (`9p`/`drvfs`/`smb`/`virtiofs`)
  // onto low-latency VM-local OverlayFS / ext4 / xfs when user didn't explicitly pin `--work-root`!
  if (!explicitWorkRoot && !env.FOSS_SCRATCH_DIR && env.FOSS_DISABLE_AUTO_SCRATCH !== 'true' && workRootStorage.isSlowHostMount) {
    const localCandidates = platform === 'linux' ? ['/var/tmp', '/tmp', os.tmpdir()] : [os.tmpdir()];
    for (const cand of localCandidates) {
      if (!cand) continue;
      const candInfo = classifyPathStorage(cand, { procMountsText, platform });
      if (candInfo.isSlowHostMount) continue;
      // Avoid tiny < 2 GB tmpfs mounts when larger /var/tmp overlay/ext4 exists
      let freeMb = null;
      try {
        const st = statfsFn(cand);
        if (st) freeMb = Math.round((Number(st.bavail || st.bfree || 0) * Number(st.bsize || 4096)) / (1024 * 1024));
      } catch {
        // ignore
      }
      if (candInfo.isTmpfs && freeMb != null && freeMb < 4096 && cand !== localCandidates[localCandidates.length - 1]) {
        continue;
      }
      workRoot = pLib.join(cand, 'foss-remediator-work');
      workRootStorage = candInfo;
      autoRelocatedWorkRoot = true;
      relocationReason = `Auto-relocated ephemeral workRoot from ${persistentStorage.fsType} host mount to low-latency VM-local ${candInfo.fsType} (${workRoot})`;
      break;
    }
  }

  // SQLite storage safety & staging strategy for Hyper-V host mounts
  const dbStorage = dbPath ? classifyPathStorage(pLib.dirname(resolvePlatformPath(dbPath, platform, '/')), { procMountsText, platform }) : persistentStorage;
  const sqliteDisableMmap = dbStorage.isSlowHostMount || env.FOSS_SQLITE_DISABLE_MMAP === 'true';
  const sqliteStageLocally = Boolean(
    dbStorage.isSlowHostMount &&
      !workRootStorage.isSlowHostMount &&
      env.FOSS_SQLITE_DISABLE_LOCAL_STAGE !== 'true'
  );

  return {
    topology,
    workRoot,
    workRootStorage,
    persistentStorage,
    dbStorage,
    autoRelocatedWorkRoot,
    relocationReason,
    sqliteStrategy: {
      disableMmap: sqliteDisableMmap,
      preferJournalMode: dbStorage.isSlowHostMount && !sqliteStageLocally ? 'DELETE' : 'WAL',
      stageLocallyOnFastFs: sqliteStageLocally,
      localStageDir: sqliteStageLocally ? pLib.join(workRoot, '.sqlite-stage') : null
    },
    diskProbePath: workRoot
  };
}

/**
 * Probes once per mount-pair whether `COPYFILE_FICLONE` is supported so `repo-manager.mjs`
 * doesn't waste failing `ioctl` syscalls on OverlayFS / ext4 / tmpfs / 9p on every file copy.
 */
export function isFicloneSupportedForPair(srcMount, dstMount) {
  const key = `${srcMount || ''}::${dstMount || ''}`;
  if (ficloneSupportCache.has(key)) return ficloneSupportCache.get(key);
  return true; // Optimistic until first EOPNOTSUPP/EXDEV marks false
}

export function markFicloneUnsupportedForPair(srcMount, dstMount) {
  const key = `${srcMount || ''}::${dstMount || ''}`;
  ficloneSupportCache.set(key, false);
}

/**
 * Computes safe inner build thread count per worker so parallel portfolio workers NEVER
 * oversubscribe Hyper-V vCPUs (e.g., 12 workers × `-T 1C` = 192 JVM threads -> throttled to `-T 1`,
 * ramping up to `-T 8` / `1C` automatically when tail-straggler monoliths run alone!).
 */
export function computePerWorkerThreadBudget({ activeWorkers = 1, effectiveCores = null } = {}) {
  const cores = Math.max(1, Number(effectiveCores) || probeRuntimeHeadroom().cpuCount || 2);
  const workers = Math.max(1, Number(activeWorkers) || 1);
  return Math.max(1, Math.floor(cores / workers));
}
