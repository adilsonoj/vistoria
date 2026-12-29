import type { Achado, Categoria, Execucao, Gravidade, Letra, NotaCategoria, NotaDominio, NotaHost } from './tipos.js';

export const PESOS: Record<Categoria, number> = { portas: 30, vazamentos: 20, tls: 15, web: 15, api: 15, dns: 5 };
export const CATEGORIAS = Object.keys(PESOS) as Categoria[];
const DESCONTO: Record<Gravidade, number> = { critico: 100, alto: 40, medio: 15, baixo: 5, info: 0 };
const COBERTURA_MINIMA = 0.7;

export function letraDe(valor: number): Letra {
  return valor >= 90 ? 'A' : valor >= 80 ? 'B' : valor >= 70 ? 'C' : valor >= 60 ? 'D' : 'F';
}

export function calcularNotaHost(execucoes: Execucao[], achados: Achado[]): NotaHost {
  const contam = achados.filter((a) => a.confianca !== 'baixa');
  const categorias = {} as Record<Categoria, NotaCategoria>;
  let pesoAplicavel = 0;
  let pesoCoberto = 0;
  let pesoComNota = 0;
  let soma = 0;

  for (const c of CATEGORIAS) {
    const aplicaveis = execucoes.filter((e) => e.categoria === c && e.status !== 'nao_aplicavel');
    if (aplicaveis.length === 0) {
      categorias[c] = { nota: null, aplicavel: false, cobertura: null };
      continue;
    }
    const concluidos = aplicaveis.filter((e) => e.status === 'passou' || e.status === 'falhou').length;
    const cobertura = concluidos / aplicaveis.length;
    pesoAplicavel += PESOS[c];
    pesoCoberto += PESOS[c] * cobertura;

    const porRegra = new Map<string, number>();
    for (const a of contam.filter((x) => x.categoria === c)) {
      const chave = a.regra === 'nuclei' ? `nuclei:${a.local ?? ''}` : a.regra;
      porRegra.set(chave, Math.max(porRegra.get(chave) ?? 0, DESCONTO[a.gravidade]));
    }
    const nota = concluidos === 0 ? null : Math.max(0, 100 - [...porRegra.values()].reduce((x, y) => x + y, 0));
    categorias[c] = { nota, aplicavel: true, cobertura };
    if (nota !== null) {
      pesoComNota += PESOS[c];
      soma += nota * PESOS[c];
    }
  }

  const cobertura = pesoAplicavel ? pesoCoberto / pesoAplicavel : 0;
  const temCritico = contam.some((a) => a.gravidade === 'critico');
  const temAlto = contam.some((a) => a.gravidade === 'alto');
  let valor = pesoComNota ? Math.round(soma / pesoComNota) : 0;
  if (temAlto) valor = Math.min(valor, 79);
  if (temCritico) valor = Math.min(valor, 59);

  const semServico = !CATEGORIAS.some((c) => c !== 'dns' && categorias[c].aplicavel);
  if (!temCritico) {
    const motivo = motivoInconclusivo(execucoes, categorias, cobertura);
    if (motivo) {
      return { valor: null, letra: null, inconclusiva: true, ...(temAlto && { maximo: 'C' as const }), ...(semServico && { semServico: true as const }), motivo, cobertura, categorias };
    }
  }
  return { valor, letra: letraDe(valor), inconclusiva: false, cobertura, categorias };
}

function motivoInconclusivo(execucoes: Execucao[], categorias: Record<Categoria, NotaCategoria>, cobertura: number): string | undefined {
  if (execucoes.some((e) => e.regra === 'varredura-portas' && (e.status === 'inconclusivo' || e.status === 'nao_executado'))) {
    return 'A varredura de portas não terminou.';
  }
  if (!CATEGORIAS.some((c) => c !== 'dns' && categorias[c].aplicavel)) return 'Não há serviço para avaliar neste endereço.';
  if (cobertura < COBERTURA_MINIMA) return `Só ${Math.round(cobertura * 100)}% dos testes foram concluídos.`;
  return undefined;
}

export function calcularNotaDominio(hosts: { host: string; nota: NotaHost }[]): NotaDominio {
  const hostsInconclusivos = hosts.filter((h) => h.nota.valor === null && !h.nota.semServico).length;
  let pior: { host: string; valor: number } | undefined;
  for (const h of hosts) {
    if (h.nota.valor !== null && (!pior || h.nota.valor < pior.valor)) pior = { host: h.host, valor: h.nota.valor };
  }
  if (!pior) return { valor: null, letra: null, inconclusiva: true, hostsInconclusivos };
  return { valor: pior.valor, letra: letraDe(pior.valor), inconclusiva: false, piorHost: pior.host, hostsInconclusivos };
}
