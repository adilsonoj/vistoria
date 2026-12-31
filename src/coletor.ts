import { createHash } from 'node:crypto';
import { mensagemDe } from './erros.js';
import { mascararTexto } from './mascara.js';
import { REGRAS, type RegraId } from './regras.js';
import type { Achado, Alvo, Execucao, Status } from './tipos.js';

const LIMITE_EVIDENCIA = 2048;

type DetalheAchado = Partial<Pick<Achado, 'local' | 'gravidade' | 'confianca' | 'titulo' | 'impacto' | 'correcao'>> & {
  evidencia: string;
  alvo?: Alvo;
};

export class Coletor {
  readonly execucoes: Execucao[] = [];
  readonly achados: Achado[] = [];

  constructor(private readonly alvoPadrao: Alvo) {}

  passou(regra: RegraId, alvo?: Alvo): void { this.registrar(regra, 'passou', undefined, alvo); }
  inconclusivo(regra: RegraId, motivo: string, alvo?: Alvo): void { this.registrar(regra, 'inconclusivo', motivo, alvo); }
  naoExecutado(regra: RegraId, motivo: string, alvo?: Alvo): void { this.registrar(regra, 'nao_executado', motivo, alvo); }
  naoAplicavel(regra: RegraId, motivo: string, alvo?: Alvo): void { this.registrar(regra, 'nao_aplicavel', motivo, alvo); }

  /** Registra o achado. Vários achados da mesma regra no mesmo alvo contam como um teste. */
  falhou(regra: RegraId, d: DetalheAchado): void {
    const alvo = d.alvo ?? this.alvoPadrao;
    const { categoria, ...padrao } = REGRAS[regra];
    const id = idDe(regra, alvo, d.local);
    if (!this.execucoes.some((e) => e.regra === regra && e.status === 'falhou' && chaveAlvo(e.alvo) === chaveAlvo(alvo))) {
      this.registrar(regra, 'falhou', undefined, alvo);
    }
    if (this.achados.some((a) => a.id === id)) return;
    // A folga garante que um segredo no limite do corte ainda seja reconhecido.
    const evidencia = mascararTexto(d.evidencia.slice(0, LIMITE_EVIDENCIA * 4));
    this.achados.push({
      id, regra, categoria, alvo,
      ...(d.local !== undefined && { local: d.local }),
      gravidade: d.gravidade ?? padrao.gravidade,
      confianca: d.confianca ?? padrao.confianca,
      titulo: d.titulo ?? padrao.titulo,
      impacto: d.impacto ?? padrao.impacto,
      correcao: d.correcao ?? padrao.correcao,
      evidencia: evidencia.length > LIMITE_EVIDENCIA ? evidencia.slice(0, LIMITE_EVIDENCIA) + '…' : evidencia,
    });
  }

  juntar(outro: Coletor): void {
    this.execucoes.push(...outro.execucoes);
    this.achados.push(...outro.achados);
  }

  private registrar(regra: RegraId, status: Status, motivo?: string, alvo?: Alvo): void {
    this.execucoes.push({
      regra, categoria: REGRAS[regra].categoria, alvo: alvo ?? this.alvoPadrao, status,
      ...(motivo !== undefined && { motivo: mascararTexto(motivo.slice(0, 2000)).slice(0, 300) }),
    });
  }
}

export const chaveAlvo = (a: Alvo) => [a.dominio ?? '', a.host ?? '', a.ip ?? '', a.porta ?? ''].join('|');

function idDe(regra: RegraId, alvo: Alvo, local = ''): string {
  return createHash('sha256').update(`${regra}|${chaveAlvo(alvo)}|${local}`).digest('hex').slice(0, 16);
}

export interface Verificacao<C> {
  nome: string;
  regras: RegraId[];
  /** true, ou o motivo de não se aplicar. */
  aplicavel(ctx: C): true | string;
  executar(ctx: C, col: Coletor): Promise<void>;
}

/** Garante que toda regra prevista termine com algum status, mesmo se o módulo falhar. */
export async function executarVerificacao<C>(v: Verificacao<C>, ctx: C, alvo: Alvo): Promise<Coletor> {
  const col = new Coletor(alvo);
  const aplicavel = v.aplicavel(ctx);
  if (aplicavel !== true) {
    for (const r of v.regras) col.naoAplicavel(r, aplicavel);
    return col;
  }
  let motivo = 'O teste não devolveu resultado.';
  try {
    await v.executar(ctx, col);
  } catch (e) {
    motivo = mensagemDe(e);
  }
  for (const r of v.regras) if (!col.execucoes.some((e) => e.regra === r)) col.inconclusivo(r, motivo);
  return col;
}
