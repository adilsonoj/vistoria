import { ORDEM } from '../codigo.js';
import type { Comparacao } from '../comparar.js';
import type { Achado } from '../tipos.js';
import { limpar, nomeAlvo, ROTULO, textoNota } from './texto.js';

export function textoComparacao(c: Comparacao): string {
  const data = (iso: string) => new Date(iso).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
  const linha = (a: Achado) => `  ${ROTULO[a.gravidade].toUpperCase().padEnd(12)} ${limpar(a.titulo)}  ${nomeAlvo(a.alvo)}${a.local ? ` ${limpar(a.local)}` : ''}${a.aceito ? ' (risco aceito)' : ''}  [${a.id}]`;
  const ordenar = (l: Achado[]) => [...l].sort((a, b) => ORDEM.indexOf(a.gravidade) - ORDEM.indexOf(b.gravidade));
  const grupo = (titulo: string, vazio: string, l: Achado[]) => (l.length ? ['', `${titulo} (${l.length})`, ...ordenar(l).map(linha)] : ['', vazio]);
  return [
    `${c.host}: de ${data(c.antes.inicio)} para ${data(c.depois.inicio)}`,
    `Nota ${textoNota(c.antes.nota)} → ${textoNota(c.depois.nota)}`,
    ...grupo('Novos', 'Nenhum achado novo.', c.novos),
    ...grupo('Corrigidos', 'Nenhuma correção confirmada.', c.corrigidos),
    ...grupo('Pendentes', 'Nenhum achado pendente.', c.pendentes),
    ...(c.naoVerificados.length ? ['', `Sem confirmação (${c.naoVerificados.length}). Não apareceram, mas isso não prova a correção.`,
      ...c.naoVerificados.flatMap(({ achado, motivo }) => [linha(achado), `               ${limpar(motivo)}`])] : []),
    ...(c.avisos.length ? ['', 'Avisos', ...c.avisos.map((a) => `  ${a}`)] : []),
  ].join('\n');
}
