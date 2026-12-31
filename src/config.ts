import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { ErroUso } from './erros.js';

/** Lê o mapa guardado em `campo`. Arquivo ausente é mapa vazio; corrompido é erro, para nunca ser sobrescrito. */
export function lerConfig<T>(arquivo: string, campo: string): Record<string, T> {
  if (!existsSync(arquivo)) return {};
  try {
    const d = JSON.parse(readFileSync(arquivo, 'utf8'))[campo];
    if (d && typeof d === 'object') return d;
  } catch { /* tratado abaixo */ }
  throw new ErroUso(`O arquivo ${arquivo} está corrompido. Corrija-o ou apague-o para começar de novo.`);
}

export function gravarConfig(arquivo: string, campo: string, dados: Record<string, unknown>): void {
  mkdirSync(dirname(arquivo), { recursive: true, mode: 0o700 });
  writeFileSync(arquivo, JSON.stringify({ [campo]: dados }, null, 2), { mode: 0o600 });
  chmodSync(arquivo, 0o600);
}
