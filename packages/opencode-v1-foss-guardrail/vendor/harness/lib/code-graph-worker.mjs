import { parentPort } from 'node:worker_threads';
import { buildCodeGraphSqlite } from './code-graph-sqlite.mjs';

if (parentPort) {
  parentPort.on('message', (msg) => {
    const { id, repoDir, ecosystem, profile } = msg || {};
    try {
      const result = buildCodeGraphSqlite(repoDir, {
        ecosystem: ecosystem || 'unknown',
        profile: profile || null
      });
      parentPort.postMessage({
        id,
        ok: true,
        result: { ...result, executedInWorker: true }
      });
    } catch (err) {
      parentPort.postMessage({
        id,
        ok: false,
        error: err?.message || String(err),
        stack: err?.stack || null
      });
    }
  });
}
