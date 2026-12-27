import path from 'node:path';
import { rotateDataKey } from '../server/key-rotation';

/**
 * Offline guided rotation entrypoint: stop Vantage, run this with the old and new key material,
 * then make the new material active (VANTAGE_DATA_KEY, key file or external secret) and restart.
 * The output is a single JSON object with counts only; key material is never printed.
 */
export function resolveRotationDbPath(env: Record<string, string | undefined> = process.env): string {
  const explicit = (env.VANTAGE_DB_PATH ?? '').trim();
  if (explicit !== '') return path.resolve(explicit);
  const dataDir = (env.VANTAGE_DATA_DIR ?? '').trim() || (env.DATA_DIR ?? '').trim() || 'data';
  return path.resolve(dataDir, 'vantage.sqlite');
}

function sanitize(text: string, secrets: readonly string[]): string {
  let output = text;
  for (const secret of secrets) {
    if (secret !== '') output = output.split(secret).join('[redacted]');
  }
  return output.replace(/[\u0000-\u001f\u007f\s]+/g, ' ').trim().slice(0, 500);
}

export function main(env: Record<string, string | undefined> = process.env): number {
  const oldRaw = env.VANTAGE_DATA_KEY_OLD ?? '';
  const newRaw = env.VANTAGE_DATA_KEY_NEW ?? '';
  const secrets = [...new Set([oldRaw, oldRaw.trim(), newRaw, newRaw.trim()].filter((value) => value !== ''))];
  try {
    const oldMaterial = oldRaw.trim();
    const newMaterial = newRaw.trim();
    if (oldMaterial === '') throw new Error('缺少 VANTAGE_DATA_KEY_OLD：请设置为 Vantage 当前使用的数据密钥。');
    if (newMaterial === '') throw new Error('缺少 VANTAGE_DATA_KEY_NEW：请设置为要切换到的新数据密钥。');
    const dbPath = resolveRotationDbPath(env);
    const result = rotateDataKey(dbPath, oldMaterial, newMaterial);
    process.stdout.write(`${JSON.stringify({ rotated: true, ...result })}\n`);
    return 0;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    process.stderr.write(`[vantage-rotate] 数据密钥轮换失败：${sanitize(detail, secrets)}\n`);
    return 1;
  }
}

const isDirectRun = typeof require !== 'undefined' && typeof module !== 'undefined' && require.main === module;
if (isDirectRun) {
  process.exitCode = main();
}
