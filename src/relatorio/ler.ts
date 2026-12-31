import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ErroUso } from '../erros.js';
import type { Achado } from '../tipos.js';
import type { Resultado } from '../varrer.js';
import { VERSAO_ESQUEMA } from '../versao.js';

export function lerRelatorio(arquivo: string): Resultado {
  let r: Resultado;
  try {
    r = JSON.parse(readFileSync(arquivo, 'utf8'));
  } catch {
    throw new ErroUso(`Não foi possível ler o relatório ${arquivo}.`);
  }
  if (r?.esquema !== VERSAO_ESQUEMA || ![r.achados, r.execucoes, r.hosts].every(Array.isArray)) throw new ErroUso(`${arquivo} não é um relatório desta versão do scan.`);
  return r;
}

/** Relatórios de um endereço, do mais novo para o mais antigo. O nome da pasta é a data. */
export function relatoriosDe(host: string, base: string): string[] {
  const pasta = join(base, host);
  if (!existsSync(pasta)) return [];
  return readdirSync(pasta).sort().reverse().map((d) => join(pasta, d, 'relatorio.json')).filter((f) => existsSync(f));
}

/** Procura o achado nos relatórios gravados e devolve a versão mais recente. */
export function acharAchado(id: string, base: string): Achado | undefined {
  let melhor: { inicio: string; achado: Achado } | undefined;
  for (const host of existsSync(base) ? readdirSync(base) : []) {
    for (const arquivo of relatoriosDe(host, base)) {
      let r: Resultado;
      try { r = lerRelatorio(arquivo); } catch { continue; }
      const achado = r.achados.find((a) => a.id === id);
      if (!achado) continue;
      if (!melhor || r.inicio > melhor.inicio) melhor = { inicio: r.inicio, achado };
      break;
    }
  }
  return melhor?.achado;
}
