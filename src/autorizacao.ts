import { join } from 'node:path';
import { gravarConfig, lerConfig } from './config.js';
import { ErroAutorizacao } from './erros.js';
import { PASTA_CONFIG } from './pastas.js';

export const ARQUIVO_AUTORIZADOS = join(PASTA_CONFIG, 'autorizados.json');

interface Pedido {
  dominio: string;
  arquivo?: string;
  autorizo?: boolean;
  /** Ausente quando não há terminal interativo. */
  perguntar?: (texto: string) => Promise<boolean>;
}

/** Protege contra engano; não é controle de acesso. Devolve todos os domínios autorizados. */
export async function garantirAutorizacao({ dominio, arquivo = ARQUIVO_AUTORIZADOS, autorizo, perguntar }: Pedido): Promise<string[]> {
  const dominios = lerConfig<string>(arquivo, 'dominios');
  if (dominios[dominio]) return Object.keys(dominios);
  if (!autorizo) {
    if (!perguntar) throw new ErroAutorizacao(`${dominio} ainda não foi autorizado. Se você é responsável por ele, rode de novo com --autorizo.`);
    if (!(await perguntar(`Você é responsável por ${dominio} e autoriza a varredura?`))) throw new ErroAutorizacao('Varredura não autorizada.');
  }
  dominios[dominio] = new Date().toISOString();
  gravarConfig(arquivo, 'dominios', dominios);
  return Object.keys(dominios);
}
