import { REGRAS } from '../regras.js';
import { ORDEM } from '../codigo.js';
import type { Achado, Alvo, Gravidade, NotaDominio, NotaHost, TipoHost } from '../tipos.js';
import type { Resultado } from '../varrer.js';

export const ROTULO: Record<Gravidade, string> = { critico: 'Crítico', alto: 'Alto', medio: 'Médio', baixo: 'Baixo', info: 'Informativo' };
export const ROTULO_TIPO: Record<TipoHost, string> = {
  web: 'Web', api: 'API', ambos: 'Web e API', redireciona: 'Redireciona', indefinido: 'Não identificado', 'sem-http': 'Sem página ou API',
};
export const AVISO_ALCANCE = 'A nota mede só o que aparece de fora. Falhas que dependem de login, como um usuário ver dados de outro, não são testadas.';
export const AVISO_REDE = 'O resultado vale para a rede usada na varredura. Se o seu IP está liberado em algum firewall ou VPN, confirme os achados de portas a partir de outra rede.';

/** Remove controles e marcas de direção de texto, que poderiam alterar a tela. Mantém a quebra de linha. */
export function limpar(t: string): string {
  return t.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, '');
}

export function nomeAlvo(a: Alvo): string {
  const h = a.host ?? a.ip ?? a.dominio ?? '';
  const nome = h.includes(':') ? `[${h}]` : h;
  return a.porta && !(a.host && (a.porta === 443 || a.porta === 80)) ? `${nome}:${a.porta}` : nome;
}

/** Achado de IP mostra quais hosts usam aquele IP. */
export function nomeAlvoComHosts(a: Alvo, r: Resultado): string {
  if (a.host || !a.ip) return nomeAlvo(a);
  const hosts = r.hosts.filter((h) => h.ips.some((i) => i.ip === a.ip)).map((h) => h.host);
  return hosts.length ? `${nomeAlvo(a)} (${resumirLista(hosts, 5)})` : nomeAlvo(a);
}

export function textoNota(n: NotaHost | NotaDominio): string {
  if ('semServico' in n && n.semServico) return 'Sem serviço';
  if (n.letra) return `${n.letra} (${n.valor})`;
  return 'maximo' in n && n.maximo ? `Inconclusiva, no máximo ${n.maximo}` : 'Inconclusiva';
}

export interface Grupo { modelo: Achado; itens: Achado[] }

/** Junta achados iguais de endereços diferentes, do mais grave para o menos grave. */
export function agrupar(achados: Achado[]): Grupo[] {
  const g = new Map<string, Grupo>();
  for (const a of achados) {
    const chave = [a.regra, a.gravidade, a.confianca, a.titulo].join('|');
    const x = g.get(chave);
    if (x) x.itens.push(a);
    else g.set(chave, { modelo: a, itens: [a] });
  }
  return [...g.values()].sort((a, b) => ORDEM.indexOf(a.modelo.gravidade) - ORDEM.indexOf(b.modelo.gravidade) || b.itens.length - a.itens.length);
}

export interface NaoTestado { teste: string; motivo: string; alvos: string[] }

export function naoTestados(r: Resultado): NaoTestado[] {
  const g = new Map<string, NaoTestado>();
  for (const e of r.execucoes) {
    if (e.status !== 'inconclusivo' && e.status !== 'nao_executado') continue;
    const teste = NOME_TESTE[e.regra] ?? REGRAS[e.regra].titulo;
    const motivo = e.motivo ?? '';
    const x = g.get(teste + motivo);
    if (!x) g.set(teste + motivo, { teste, motivo, alvos: [nomeAlvo(e.alvo)] });
    else if (!x.alvos.includes(nomeAlvo(e.alvo))) x.alvos.push(nomeAlvo(e.alvo));
  }
  // Uma linha por motivo, para não repetir a mesma causa em dezenas de testes.
  const porMotivo = new Map<string, NaoTestado & { testes: string[] }>();
  for (const x of g.values()) {
    const chave = x.motivo + x.alvos.join();
    const y = porMotivo.get(chave);
    if (y) y.testes.push(x.teste);
    else porMotivo.set(chave, { ...x, testes: [x.teste] });
  }
  return [...porMotivo.values()].map((x) => ({ teste: x.testes.join('; '), motivo: x.motivo, alvos: x.alvos }));
}

const NOME_TESTE: Partial<Record<keyof typeof REGRAS, string>> = {
  nuclei: 'Testes do Nuclei', 'banco-exposto': 'Bancos e filas expostos', 'dkim-nao-encontrado': 'DKIM', 'caa-ausente': 'CAA', 'dnssec-ausente': 'DNSSEC',
  'spf-ausente': 'SPF', 'dmarc-ausente': 'DMARC', 'csp-ausente': 'Content-Security-Policy', 'hsts-ausente': 'HSTS',
};

export function resumirLista(itens: string[], max: number): string {
  return itens.length <= max ? itens.join(', ') : `${itens.slice(0, max).join(', ')} e mais ${itens.length - max}`;
}
