import { homedir } from 'node:os';
import { join } from 'node:path';

export const PASTA_CONFIG = join(homedir(), '.config', 'scan');
export const PASTA_DADOS = join(homedir(), '.local', 'share', 'scan-cli');
/** Fora da pasta atual, para a lista de falhas não ir parar no repositório de outro projeto. */
export const PASTA_RELATORIOS = join(PASTA_DADOS, 'relatorios');
