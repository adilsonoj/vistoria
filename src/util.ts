/** Aplica `f` com no máximo `n` execuções ao mesmo tempo, mantendo a ordem. */
export async function emParalelo<T, R>(itens: readonly T[], n: number, f: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const saida = new Array<R>(itens.length);
  let prox = 0;
  await Promise.all(Array.from({ length: Math.min(n, itens.length) }, async () => {
    while (prox < itens.length) {
      const i = prox++;
      saida[i] = await f(itens[i]!, i);
    }
  }));
  return saida;
}
