import { chaveAlvo } from './coletor.js';
import { ErroUso } from './erros.js';
import type { RegraId } from './regras.js';
import type { Achado, Alvo, NotaDominio } from './tipos.js';
import type { Resultado } from './varrer.js';

export interface Comparacao {
  host: string;
  antes: { inicio: string; nota: NotaDominio };
  depois: { inicio: string; nota: NotaDominio };
  novos: Achado[];
  pendentes: Achado[];
  corrigidos: Achado[];
  /** Sumiram, mas a varredura nova não prova que foram corrigidos. */
  naoVerificados: { achado: Achado; motivo: string }[];
  avisos: string[];
}

/** Regras das sondas de porta. Só registram falha: quem prova que a sonda terminou é o `banco-exposto` do IP. */
const DE_PORTA: RegraId[] = ['servico-sem-autenticacao', 'banco-exposto', 'porta-sensivel-aberta', 'acesso-administrativo-exposto'];

export function comparar(antes: Resultado, depois: Resultado): Comparacao {
  if (antes.entrada.host !== depois.entrada.host) throw new ErroUso(`Os relatórios são de endereços diferentes: ${antes.entrada.host} e ${depois.entrada.host}.`);
  const idsAntes = new Set(antes.achados.map((a) => a.id));
  const idsDepois = new Set(depois.achados.map((a) => a.id));
  const c: Comparacao = {
    host: depois.entrada.host, antes: { inicio: antes.inicio, nota: antes.nota }, depois: { inicio: depois.inicio, nota: depois.nota },
    novos: depois.achados.filter((a) => !idsAntes.has(a.id)), pendentes: depois.achados.filter((a) => idsAntes.has(a.id)),
    corrigidos: [], naoVerificados: [], avisos: [],
  };
  for (const achado of antes.achados.filter((a) => !idsDepois.has(a.id))) {
    const motivo = semProva(achado, depois);
    if (motivo === undefined) c.corrigidos.push(achado);
    else c.naoVerificados.push({ achado, motivo });
  }
  if (antes.ferramenta.regras !== depois.ferramenta.regras) c.avisos.push('As regras mudaram entre as duas varreduras. Um achado novo pode ser só um teste que não existia.');
  if (!antes.completo) c.avisos.push('A varredura mais antiga foi interrompida.');
  if (!depois.completo) c.avisos.push('A varredura mais nova foi interrompida.');
  return c;
}

/** undefined quando a correção foi provada; senão, o motivo da dúvida. */
function semProva(a: Achado, { execucoes, hosts }: Resultado): string | undefined {
  const { ip, porta } = a.alvo;
  const em = (alvo: Alvo, regra: RegraId) => execucoes.filter((e) => e.regra === regra && chaveAlvo(e.alvo) === chaveAlvo(alvo));
  const passou = (alvo: Alvo, regra: RegraId) => em(alvo, regra).some((e) => e.status === 'passou');
  // O módulo de painéis também acusa serviços HTTP sem senha; o local dele é "Produto /caminho".
  const dePainel = a.regra === 'servico-sem-autenticacao' && !!a.local?.includes(' /');

  if (ip && porta) {
    const aberta = hosts.some((h) => h.portas.includes(porta) && h.ips.some((i) => i.ip === ip));
    if (!aberta) {
      return passou({ ip }, 'varredura-portas') && passou({ ip }, 'varredura-portas-completa') ? undefined
        : 'A porta não apareceu aberta, mas a varredura de portas não foi completa.';
    }
    if (DE_PORTA.includes(a.regra) && !dePainel) {
      if (em(a.alvo, a.regra).length) return PARCIAL;
      return passou({ ip }, 'banco-exposto') || DE_PORTA.some((r) => em(a.alvo, r).length) ? undefined : 'A porta continua aberta, e o serviço não foi identificado.';
    }
  }

  const testes = em(a.alvo, dePainel ? 'painel-sem-login' : a.regra);
  const incompleto = testes.find((e) => e.status === 'inconclusivo' || e.status === 'nao_executado');
  if (incompleto) return incompleto.motivo ?? 'O teste não terminou.';
  // Cada teste do Nuclei é independente; nas outras regras, uma falha pode ter encerrado a busca pelas demais.
  if (testes.some((e) => e.status === 'falhou')) return a.regra === 'nuclei' ? undefined : PARCIAL;
  if (testes.some((e) => e.status === 'passou')) return undefined;
  const naoAplicavel = testes.find((e) => e.status === 'nao_aplicavel');
  if (naoAplicavel) return a.regra === 'cname-orfao' ? undefined : `O teste não se aplicou desta vez. ${naoAplicavel.motivo ?? ''}`.trim();
  return 'Este endereço não foi testado desta vez.';
}

const PARCIAL = 'O mesmo teste ainda acusa outro problema neste endereço.';
