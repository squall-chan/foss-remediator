import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ADAPTERS_DIR = path.resolve(__dirname, '../../adapters');
const ADAPTER_IDS = ['java-maven', 'node-npm', 'python-pip', 'dotnet-nuget'];

export async function loadAdapter(ecosystemId) {
  const dir = path.join(ADAPTERS_DIR, ecosystemId);
  const metaPath = path.join(dir, 'adapter.json');
  const modPath = path.join(dir, 'adapter.mjs');
  if (!fs.existsSync(metaPath) || !fs.existsSync(modPath)) {
    throw new Error(`Unknown ecosystem adapter: ${ecosystemId}`);
  }
  const metadata = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
  const adapter = await import(pathToFileURL(modPath).href);
  return { ecosystem: ecosystemId, metadata, adapter };
}

export async function detectAdapter(repoDir) {
  let best = null;
  for (const id of ADAPTER_IDS) {
    const loaded = await loadAdapter(id);
    const detection = await loaded.adapter.detect(repoDir);
    if (detection.matched && (!best || detection.confidence > best.detection.confidence)) {
      best = { ...loaded, detection };
    }
  }
  if (!best) {
    throw new Error(`Could not detect a supported language ecosystem in ${repoDir}`);
  }
  return best;
}

export function listAdapterMetadata() {
  return ADAPTER_IDS.map((id) =>
    JSON.parse(fs.readFileSync(path.join(ADAPTERS_DIR, id, 'adapter.json'), 'utf8'))
  );
}
