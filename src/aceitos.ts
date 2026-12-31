import { join } from 'node:path';
import { ORDEM } from './codigo.js';
import { gravarConfig, lerConfig } from './config.js';
import { ErroUso } from './erros.js';
import { PASTA_CONFIG } from './pastas.js';
import type { RegraId } from './regras.js';
import { nomeAlvo } from './relatorio/texto.js';
import type { Achado, Gravidade } from './tipos.js';

export const ARQUIVO_ACEITOS = join(PASTA_CONFIG, 'aceitos.json');
const DIAS_PADRAO = 90;
const DIAS_MAXIMO = 365;

/** Risco conhecido que a equipe decidiu manter por um tempo. */
export interface Aceite {
  id: string;
  regra: RegraId;
  titulo: string;
  alvo: string;
  /** Gravidade no momento do aceite: se aumentar, o aceite perde o efeito. */
  gravidade: Gravidade;
  motivo: string;
  em: string;
  /** Último dia de validade, AAAA-MM-DD. */
  ate: string;
}

export const lerAceitos = (arquivo = ARQUIVO_ACEITOS): Aceite[] => Object.values(lerConfig<Aceite>(arquivo, 'aceitos'));

interface PedidoAceite { achado: Achado; motivo: string; ate?: string | undefined; arquivo?: string; agora?: Date }

export function aceitar({ achado, motivo, ate, arquivo = ARQUIVO_ACEITOS, agora = new Date() }: PedidoAceite): Aceite {
  if (!motivo.trim()) throw new ErroUso('Informe o motivo com --motivo.');
  const validade = ate ?? dia(agora, DIAS_PADRAO);
  if (!dataValida(validade)) throw new ErroUso('Informe a validade como AAAA-MM-DD, por exemplo 2027-03-31.');
  if (validade < dia(agora) || validade > dia(agora, DIAS_MAXIMO)) throw new ErroUso('A validade precisa ser de hoje até daqui a um ano.');
  const aceite: Aceite = {
    id: achado.id, regra: achado.regra, titulo: achado.titulo, alvo: nomeAlvo(achado.alvo), gravidade: achado.gravidade,
    motivo: motivo.trim(), em: agora.toISOString(), ate: validade,
  };
  gravarConfig(arquivo, 'aceitos', { ...lerConfig(arquivo, 'aceitos'), [achado.id]: aceite });
  return aceite;
}

export function revogar(id: string, arquivo = ARQUIVO_ACEITOS): boolean {
  const { [id]: atual, ...resto } = lerConfig<Aceite>(arquivo, 'aceitos');
  if (!atual) return false;
  gravarConfig(arquivo, 'aceitos', resto);
  return true;
}

/** Marca os achados aceitos. Eles continuam no relatório e na nota, mas não acionam o --fail-on. */
export function aplicarAceitos(achados: Achado[], aceitos: Aceite[], agora = new Date()): { achados: Achado[]; avisos: string[] } {
  const porId = new Map(aceitos.map((a) => [a.id, a]));
  const avisos: string[] = [];
  const marcados = achados.map((a) => {
    const x = porId.get(a.id);
    if (!x) return a;
    if (ORDEM.indexOf(a.gravidade) < ORDEM.indexOf(x.gravidade)) avisos.push(`O risco aceito ${a.id} (${a.titulo}) ficou mais grave e voltou para a lista.`);
    else if (x.ate < dia(agora)) avisos.push(`O aceite do risco ${a.id} (${a.titulo}) venceu em ${dataBr(x.ate)}.`);
    else return { ...a, aceito: { motivo: x.motivo, ate: x.ate } };
    return a;
  });
  return { achados: marcados, avisos };
}

export const dataBr = (iso: string) => iso.split('-').reverse().join('/');

/** Data local, somando dias, em AAAA-MM-DD. */
function dia(d: Date, mais = 0): string {
  const x = new Date(d.getFullYear(), d.getMonth(), d.getDate() + mais);
  return [x.getFullYear(), x.getMonth() + 1, x.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
}

function dataValida(t: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
  return !!m && dia(new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]))) === t;
}
