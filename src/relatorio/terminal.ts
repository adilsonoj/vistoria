import type { Resultado } from '../varrer.js';
import { agrupar, AVISO_ALCANCE, AVISO_REDE, limpar, naoTestados, nomeAlvoComHosts, resumirLista, ROTULO, ROTULO_TIPO, textoNota } from './texto.js';

const CORES = { critico: '1;31', alto: '31', medio: '33', baixo: '36', info: '2' } as const;

export function resumoTerminal(r: Resultado, cor: boolean): string {
  const pintar = (c: string, t: string) => (cor ? `\u001b[${c}m${t}\u001b[0m` : t);
  const linhas: string[] = ['', pintar('1', `${r.entrada.host}   Nota ${textoNota(r.nota)}`)];
  if (r.nota.hostsInconclusivos && !r.nota.inconclusiva) linhas.push(`Parcial: ${r.nota.hostsInconclusivos} host(s) sem resultado conclusivo.`);
  if (!r.completo) linhas.push(pintar('33', 'Varredura interrompida: o resultado está incompleto.'));

  linhas.push('');
  const hosts = [...r.hosts].sort((a, b) => (a.nota.valor ?? 101) - (b.nota.valor ?? 101));
  for (const h of hosts.slice(0, 20)) {
    const portas = h.portas.length ? `portas ${resumirLista(h.portas.map(String), 10)}` : '';
    linhas.push(`  ${textoNota(h.nota).padEnd(14)} ${h.host}  ${[ROTULO_TIPO[h.tipo], portas, `cobertura ${Math.round(h.nota.cobertura * 100)}%`].filter(Boolean).join(', ')}`);
    if (h.nota.motivo) linhas.push(`                 ${h.nota.motivo}`);
  }
  if (hosts.length > 20) linhas.push(`  e mais ${hosts.length - 20} host(s) no relatório`);

  const ativos = r.achados.filter((a) => !a.aceito);
  const grupos = agrupar(ativos);
  linhas.push('');
  for (const { modelo: a, itens } of grupos.filter((g) => ['critico', 'alto', 'medio'].includes(g.modelo.gravidade))) {
    linhas.push(`${pintar(CORES[a.gravidade], ROTULO[a.gravidade].toUpperCase().padEnd(8))} ${limpar(a.titulo)}${a.confianca === 'alta' ? '' : ` (confiança ${a.confianca === 'media' ? 'média' : 'baixa'})`}`);
    linhas.push(`         Onde: ${resumirLista([...new Set(itens.map((i) => nomeAlvoComHosts(i.alvo, r)))], 4)}`);
    linhas.push(`         Id: ${resumirLista(itens.map((i) => i.id), 4)}`);
    linhas.push(`         Correção: ${limpar(a.correcao).replace(/\n/g, ' ')}`, '');
  }
  const menores = ativos.filter((a) => a.gravidade === 'baixo' || a.gravidade === 'info').length;
  if (menores) linhas.push(`${menores} achado(s) de gravidade baixa ou informativa estão no relatório.`);
  const aceitos = r.achados.length - ativos.length;
  if (aceitos) linhas.push(`${aceitos} risco(s) aceito(s) contam na nota, mas não acionam o --fail-on. Veja no relatório.`);
  if (!r.achados.length) linhas.push('Nenhum achado.');

  const faltou = naoTestados(r);
  if (faltou.length) {
    linhas.push('', pintar('1', 'Não testado'));
    for (const f of faltou.slice(0, 8)) linhas.push(`  ${limpar(resumirLista(f.teste.split('; '), 3))}: ${limpar(f.motivo)} (${resumirLista(f.alvos, 3)})`);
    if (faltou.length > 8) linhas.push(`  e mais ${faltou.length - 8} no relatório`);
  }
  if (r.avisos.length) linhas.push('', pintar('1', 'Avisos'), ...r.avisos.map((a) => `  ${limpar(a)}`));
  linhas.push('', AVISO_ALCANCE, AVISO_REDE);
  return linhas.join('\n');
}
