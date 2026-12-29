import { spawn } from 'node:child_process';

export interface SaidaProcesso {
  /** null quando o comando não existe ou foi encerrado. */
  codigo: number | null;
  saida: string;
  erro: string;
  fim: 'normal' | 'ausente' | 'tempo' | 'interrompido';
}

interface OpcoesProcesso {
  tempoMs: number;
  sinal?: AbortSignal;
  limiteSaida?: number;
}

/** Executa sem shell. Nunca lança: o motivo do término vem em `fim`. */
export function rodar(comando: string, args: string[], { tempoMs, sinal, limiteSaida = 50_000_000 }: OpcoesProcesso): Promise<SaidaProcesso> {
  return new Promise((resolve) => {
    let fim: SaidaProcesso['fim'] = 'normal';
    let saida = '';
    let erro = '';
    if (sinal?.aborted) { resolve({ codigo: null, saida, erro, fim: 'interrompido' }); return; }

    const p = spawn(comando, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const encerrar = (motivo: 'tempo' | 'interrompido') => {
      fim = motivo;
      p.kill('SIGTERM');
      setTimeout(() => p.kill('SIGKILL'), 3000).unref();
    };
    const relogio = setTimeout(() => encerrar('tempo'), tempoMs);
    const aoInterromper = () => encerrar('interrompido');
    sinal?.addEventListener('abort', aoInterromper, { once: true });
    const terminar = (codigo: number | null) => {
      clearTimeout(relogio);
      sinal?.removeEventListener('abort', aoInterromper);
      resolve({ codigo, saida, erro, fim });
    };

    p.stdout.setEncoding('utf8').on('data', (d: string) => { if (saida.length < limiteSaida) saida += d; });
    p.stderr.setEncoding('utf8').on('data', (d: string) => { if (erro.length < 100_000) erro += d; });
    p.on('error', (e: NodeJS.ErrnoException) => { if (e.code === 'ENOENT') fim = 'ausente'; erro += e.message; terminar(null); });
    p.on('close', (codigo) => terminar(fim === 'normal' ? codigo : null));
  });
}
