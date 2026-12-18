import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createGenericAdapter } from './generic-adapter.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ADAPTERS_DIR = path.resolve(__dirname, '../../adapters');
const REGISTRY_PATH = path.join(ADAPTERS_DIR, 'registry.json');

let _cachedBaseRegistry = null;
const _specializedAdapterCache = new Map();

function getBaseRegistry() {
  if (!_cachedBaseRegistry) {
    _cachedBaseRegistry = fs.existsSync(REGISTRY_PATH)
      ? JSON.parse(fs.readFileSync(REGISTRY_PATH, 'utf8')).ecosystems || {}
      : {};
  }
  return _cachedBaseRegistry;
}

export function loadEcosystemRegistry(repoDir = null) {
  const base = getBaseRegistry();
  if (!repoDir) return base;

  // Allow any repository to declare a custom/new language or framework purely via JSON
  // at <repoDir>/.foss-remediator/ecosystem.json — zero JS code required!
  const customPath = path.join(path.resolve(repoDir), '.foss-remediator', 'ecosystem.json');
  if (!fs.existsSync(customPath)) return base;

  const merged = { ...base };
  try {
    const custom = JSON.parse(fs.readFileSync(customPath, 'utf8'));
    if (custom.id) {
      merged[custom.id] = custom;
    } else if (custom.ecosystems) {
      Object.assign(merged, custom.ecosystems);
    }
  } catch {
    // Ignore malformed custom profile
  }
  return merged;
}

export function getEcosystemProfile(ecosystemId, repoDir = null) {
  const registry = loadEcosystemRegistry(repoDir);
  return registry[ecosystemId] || null;
}

export async function loadAdapter(ecosystemId, repoDir = null, { registry = null } = {}) {
  const reg = registry || loadEcosystemRegistry(repoDir);
  const profile = reg[ecosystemId] || null;

  if (_specializedAdapterCache.has(ecosystemId)) {
    const cached = _specializedAdapterCache.get(ecosystemId);
    return { ...cached, profile: profile || cached.profile };
  }

  const dir = path.join(ADAPTERS_DIR, ecosystemId);
  const metaPath = path.join(dir, 'adapter.json');
  const modPath = path.join(dir, 'adapter.mjs');

  // Prefer specialized adapter.mjs when available, otherwise dynamically instantiate zero-code generic adapter from JSON profile!
  if (fs.existsSync(modPath)) {
    const metadata = fs.existsSync(metaPath)
      ? JSON.parse(fs.readFileSync(metaPath, 'utf8'))
      : { id: ecosystemId, displayName: profile?.displayName || ecosystemId };
    const adapter = await import(pathToFileURL(modPath).href);
    const loaded = { ecosystem: ecosystemId, metadata, profile, adapter };
    _specializedAdapterCache.set(ecosystemId, loaded);
    return loaded;
  }

  if (profile) {
    const adapter = createGenericAdapter(ecosystemId, profile);
    return {
      ecosystem: ecosystemId,
      metadata: { id: ecosystemId, displayName: profile.displayName || ecosystemId, declarative: true },
      profile,
      adapter
    };
  }

  throw new Error(`Unknown ecosystem adapter: ${ecosystemId}`);
}

export async function detectAdapter(repoDir) {
  const registry = loadEcosystemRegistry(repoDir);
  // Check custom repo-local profiles first, then all built-in declarative & specialized adapters (1x registry load!)
  const ids = Object.keys(registry);
  let best = null;
  for (const id of ids) {
    const loaded = await loadAdapter(id, repoDir, { registry });
    const detection = await loaded.adapter.detect(repoDir);
    if (detection.matched && (!best || detection.confidence > best.detection.confidence)) {
      best = { ...loaded, detection };
    }
  }
  if (best) return best;

  // Universal SBOM / fallback mode for any unrecognized language or framework
  const fallbackProfile = {
    displayName: 'Generic Polyglot Fallback',
    manifests: ['bom.json', 'sbom.json', 'cyclonedx.json'],
    manifestParser: 'sbom-only',
    purlType: 'generic',
    extensions: [],
    commentStyle: 'c-style',
    ignoreDirs: ['.git', 'node_modules', 'target', 'build', 'dist', 'vendor', '.venv', '.foss-remediator', '.opencode']
  };
  const fallbackAdapter = createGenericAdapter('generic', fallbackProfile);
  return {
    ecosystem: 'generic',
    metadata: { id: 'generic', displayName: fallbackProfile.displayName, declarative: true },
    profile: fallbackProfile,
    adapter: fallbackAdapter,
    detection: { matched: true, confidence: 0.5, buildTool: 'generic', manifests: [] }
  };
}

export function listAdapterMetadata(repoDir = null) {
  const registry = loadEcosystemRegistry(repoDir);
  return Object.entries(registry).map(([id, profile]) => ({
    id,
    displayName: profile.displayName || id,
    manifests: profile.manifests || [],
    extensions: profile.extensions || [],
    declarative: !fs.existsSync(path.join(ADAPTERS_DIR, id, 'adapter.mjs'))
  }));
}
