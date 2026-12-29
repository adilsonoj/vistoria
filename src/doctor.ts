import { existsSync } from 'node:fs';
import { rodar } from './rede/processo.js';
import { PASTA_TEMPLATES, VERSAO_TEMPLATES } from './verificacoes/nuclei.js';

export async function versaoDe(comando: string, args: string[], re: RegExp): Promise<string | null> {
  const r = await rodar(comando, args, { tempoMs: 15_000 });
  return r.fim === 'ausente' ? null : (re.exec(r.saida + r.erro)?.[1] ?? 'versão desconhecida');
}

export async function lerVersoes() {
  const [nmap, nuclei, subfinder] = await Promise.all([
    versaoDe('nmap', ['--version'], /Nmap version (\S+)/),
    versaoDe('nuclei', ['-version', '-duc'], /Version: v?(\S+)/i),
    versaoDe('subfinder', ['-version', '-duc'], /Version: v?(\S+)/i),
  ]);
  return { nmap, nuclei, subfinder, templates: existsSync(PASTA_TEMPLATES) ? VERSAO_TEMPLATES : null };
}

/** Devolve true quando o obrigatório está instalado. */
export async function doctor(escrever: (t: string) => void): Promise<boolean> {
  const v = await lerVersoes();
  const linha = (nome: string, versao: string | null, falta: string) =>
    escrever(versao ? `ok      ${nome} ${versao}` : `falta   ${nome}: ${falta}`);
  linha('nmap', v.nmap, 'obrigatório para portas. Instale com: brew install nmap');
  linha('nuclei', v.nuclei, 'opcional, amplia os testes. Instale com: brew install nuclei');
  linha('testes do nuclei', v.templates, `opcional. Baixe com:\n        git clone --depth 1 --branch ${VERSAO_TEMPLATES} https://github.com/projectdiscovery/nuclei-templates "${PASTA_TEMPLATES}"`);
  linha('subfinder', v.subfinder, 'opcional, acha mais subdomínios. Instale com: brew install subfinder');
  return v.nmap !== null;
}
