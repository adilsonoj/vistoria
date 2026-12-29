import { randomBytes } from 'node:crypto';
import { NOMES_COMUNS } from './dados/nomes.js';
import { hostValido } from './entrada.js';
import { mensagemDe } from './erros.js';
import type { Dns } from './rede/dns.js';
import { rodar } from './rede/processo.js';
import { emParalelo } from './util.js';

const MAX_HOSTS = 300;

export type BuscarCertificados = (dominio: string, op: { avisar: (texto: string) => void }) => Promise<string[]>;

interface OpcoesDescoberta {
  dominio: string;
  dns: Dns;
  certificados: BuscarCertificados;
  /** null quando a ferramenta não está instalada. */
  subfinder: (dominio: string) => Promise<string[] | null>;
}

export async function descobrirHosts({ dominio, dns, certificados, subfinder }: OpcoesDescoberta): Promise<{ hosts: string[]; avisos: string[] }> {
  const avisos: string[] = [];
  const conhecidos = new Set([dominio, `www.${dominio}`]);
  const incluir = (nomes: string[]) => {
    for (const n of nomes) {
      const h = n.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if ((h === dominio || h.endsWith(`.${dominio}`)) && hostValido(h)) conhecidos.add(h);
    }
  };

  const [ct, sf] = await Promise.allSettled([certificados(dominio, { avisar: (t) => avisos.push(t) }), subfinder(dominio)]);
  if (ct.status === 'fulfilled') incluir(ct.value);
  else avisos.push(`A busca por certificados públicos falhou (${mensagemDe(ct.reason)}). Podem faltar subdomínios.`);
  if (sf.status === 'fulfilled' && sf.value) incluir(sf.value);
  else avisos.push('O subfinder não rodou. Podem faltar subdomínios.');

  // Se nomes aleatórios resolvem, a lista de nomes comuns não prova nada.
  const aleatorios = await Promise.all([1, 2].map(() => dns.a(`${randomBytes(8).toString('hex')}.${dominio}`).catch(() => [])));
  const curinga = aleatorios.some((r) => r.length > 0);
  if (curinga) avisos.push(`O DNS de ${dominio} responde a qualquer nome. Só foram usados nomes vistos em fontes públicas.`);
  else for (const n of NOMES_COMUNS) conhecidos.add(`${n}.${dominio}`);

  let falhas = 0;
  const candidatos = [...conhecidos];
  const ativos = await emParalelo(candidatos, 20, async (h) => {
    try {
      return (await dns.a(h)).length > 0 || (await dns.cname(h)).length > 0 || (await dns.aaaa(h)).length > 0;
    } catch {
      falhas++;
      return false;
    }
  });
  if (falhas) avisos.push(`O DNS não respondeu para ${falhas} nome(s), que ficaram de fora.`);

  const hosts = candidatos.filter((h, i) => h === dominio || ativos[i]).sort((x, y) => (x === dominio ? -1 : y === dominio ? 1 : x.localeCompare(y)));
  if (hosts.length > MAX_HOSTS) avisos.push(`Foram encontrados ${hosts.length} hosts; só os ${MAX_HOSTS} primeiros serão varridos.`);
  return { hosts: hosts.slice(0, MAX_HOSTS), avisos };
}

interface OpcoesCertificados { buscar?: typeof fetch; sinal?: AbortSignal; avisar?: (texto: string) => void }

/** Certificate Transparency: crt.sh e, se falhar, Cert Spotter. */
export async function buscarCertificados(dominio: string, { buscar = fetch, sinal, avisar }: OpcoesCertificados = {}): Promise<string[]> {
  const ler = async (url: string) => {
    const r = await buscar(url, { signal: AbortSignal.any([AbortSignal.timeout(30_000), ...(sinal ? [sinal] : [])]) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return (await r.json()) as Record<string, unknown>[];
  };
  try {
    const certs = await ler(`https://crt.sh/?q=${encodeURIComponent(`%.${dominio}`)}&output=json`);
    return [...new Set(certs.flatMap((c) => String(c.name_value ?? '').split('\n')))].filter(Boolean);
  } catch (e) {
    if (sinal?.aborted) throw e;
    const certs = await ler(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(dominio)}&include_subdomains=true&expand=dns_names`);
    avisar?.('O crt.sh não respondeu. Foi usada uma fonte menos completa, e podem faltar subdomínios.');
    return [...new Set(certs.flatMap((c) => (c.dns_names as string[] | undefined) ?? []))];
  }
}

export async function rodarSubfinder(dominio: string, sinal?: AbortSignal): Promise<string[] | null> {
  const r = await rodar('subfinder', ['-silent', '-d', dominio], { tempoMs: 180_000, ...(sinal && { sinal }) });
  return r.codigo === 0 ? r.saida.split('\n').filter(Boolean) : null;
}
