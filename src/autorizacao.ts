import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { ErroAutorizacao, ErroUso } from './erros.js';

export const ARQUIVO_AUTORIZADOS = join(homedir(), '.config', 'scan', 'autorizados.json');

interface Pedido {
  dominio: string;
  arquivo?: string;
  autorizo?: boolean;
  /** Ausente quando não há terminal interativo. */
  perguntar?: (texto: string) => Promise<boolean>;
}

/** Protege contra engano; não é controle de acesso. Devolve todos os domínios autorizados. */
export async function garantirAutorizacao({ dominio, arquivo = ARQUIVO_AUTORIZADOS, autorizo, perguntar }: Pedido): Promise<string[]> {
  const dominios = ler(arquivo);
  if (dominios[dominio]) return Object.keys(dominios);
  if (!autorizo) {
    if (!perguntar) throw new ErroAutorizacao(`${dominio} ainda não foi autorizado. Se você é responsável por ele, rode de novo com --autorizo.`);
    if (!(await perguntar(`Você é responsável por ${dominio} e autoriza a varredura?`))) throw new ErroAutorizacao('Varredura não autorizada.');
  }
  dominios[dominio] = new Date().toISOString();
  mkdirSync(dirname(arquivo), { recursive: true, mode: 0o700 });
  writeFileSync(arquivo, JSON.stringify({ dominios }, null, 2), { mode: 0o600 });
  chmodSync(arquivo, 0o600);
  return Object.keys(dominios);
}

function ler(arquivo: string): Record<string, string> {
  if (!existsSync(arquivo)) return {};
  try {
    const d = JSON.parse(readFileSync(arquivo, 'utf8')).dominios;
    if (d && typeof d === 'object') return d;
  } catch { /* tratado abaixo */ }
  throw new ErroUso(`O arquivo ${arquivo} está corrompido. Corrija-o ou apague-o para autorizar de novo.`);
}
