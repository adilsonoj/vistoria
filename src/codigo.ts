import type { Gravidade } from './tipos.js';
import type { Resultado } from './varrer.js';

export const ORDEM: Gravidade[] = ['critico', 'alto', 'medio', 'baixo', 'info'];

/** 0 concluída, 1 achado no nível pedido, 4 nada no nível, mas o resultado não é conclusivo. */
export function codigoSaida(r: Pick<Resultado, 'completo' | 'achados' | 'nota'>, failOn?: Gravidade): 0 | 1 | 4 {
  if (!failOn) return 0;
  const limite = ORDEM.indexOf(failOn);
  if (r.achados.some((a) => !a.aceito && a.confianca !== 'baixa' && ORDEM.indexOf(a.gravidade) <= limite)) return 1;
  return !r.completo || r.nota.inconclusiva || r.nota.hostsInconclusivos > 0 ? 4 : 0;
}
