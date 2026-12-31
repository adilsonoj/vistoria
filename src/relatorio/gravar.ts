import { chmodSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { PASTA_RELATORIOS } from '../pastas.js';
import type { Resultado } from '../varrer.js';
import { gerarHtml } from './html.js';

export interface Gravador { pasta: string; gravar(r: Resultado): { html: string; json: string } }

/** Cada execução tem a sua pasta; gravações parciais são substituídas pela final. */
export function criarGravador(host: string, inicio: Date, base = PASTA_RELATORIOS): Gravador {
  const pasta = join(base, host, inicio.toISOString().slice(0, 19).replace(/:/g, '-'));
  const escrever = (nome: string, conteudo: string) => {
    const destino = join(pasta, nome);
    writeFileSync(`${destino}.tmp`, conteudo, { mode: 0o600 });
    chmodSync(`${destino}.tmp`, 0o600);
    renameSync(`${destino}.tmp`, destino);
    return destino;
  };
  return {
    pasta,
    gravar(r) {
      mkdirSync(pasta, { recursive: true, mode: 0o700 });
      return { html: escrever('relatorio.html', gerarHtml(r)), json: escrever('relatorio.json', JSON.stringify(r, null, 2)) };
    },
  };
}
