import ipaddr from 'ipaddr.js';
import borda from './dados/borda.json' with { type: 'json' };
import { dominioRaiz } from './entrada.js';
import type { Dns } from './rede/dns.js';
import type { TipoEscopo } from './tipos.js';

export interface IpClassificado { ip: string; tipo: TipoEscopo; provedor?: string }
export interface HostClassificado { host: string; ips: IpClassificado[]; cnames: string[] }

interface OpcoesEscopo {
  dns: Dns;
  autorizados: string[];
  /** Só para o laboratório de testes. */
  permitirPrivado?: boolean;
}

const FAIXAS = Object.entries(borda)
  .filter((e): e is [string, string[]] => Array.isArray(e[1]))
  .flatMap(([provedor, faixas]) => faixas.map((f) => ({ provedor, faixa: ipaddr.parseCIDR(f) })));

const PLATAFORMAS: [string, string][] = [
  ['cloudfront.net', 'CloudFront'], ['cdn.cloudflare.net', 'Cloudflare'], ['pages.dev', 'Cloudflare'], ['workers.dev', 'Cloudflare'],
  ['fastly.net', 'Fastly'], ['vercel-dns.com', 'Vercel'], ['vercel.app', 'Vercel'], ['vercel-dns-0.com', 'Vercel'],
  ['netlify.app', 'Netlify'], ['netlifyglobalcdn.com', 'Netlify'], ['github.io', 'GitHub Pages'], ['herokudns.com', 'Heroku'],
  ['herokuapp.com', 'Heroku'], ['akamaiedge.net', 'Akamai'], ['edgekey.net', 'Akamai'], ['edgesuite.net', 'Akamai'],
  ['azureedge.net', 'Azure'], ['azurefd.net', 'Azure'], ['azurewebsites.net', 'Azure'], ['onrender.com', 'Render'],
  ['up.railway.app', 'Railway'], ['fly.dev', 'Fly.io'], ['web.app', 'Firebase'], ['firebaseapp.com', 'Firebase'],
];

export function plataformaDe(host: string): string | undefined {
  return PLATAFORMAS.find(([s]) => host === s || host.endsWith(`.${s}`))?.[1];
}

export async function classificarHost(host: string, op: OpcoesEscopo): Promise<HostClassificado> {
  const [a, aaaa] = await Promise.all([op.dns.a(host), op.dns.aaaa(host)]);
  const cnames: string[] = [];
  for (let atual = host; cnames.length < 10;) {
    const [prox] = await op.dns.cname(atual);
    if (!prox || prox === host || cnames.includes(prox)) break;
    cnames.push(prox);
    atual = prox;
  }
  const deFora = cnames.find((c) => !op.autorizados.includes(dominioRaiz(c) ?? c));
  const ips = [...new Set([...a, ...aaaa])].map((ip) => classificarIp(ip, deFora, op.permitirPrivado));
  return { host, ips, cnames };
}

function classificarIp(texto: string, cnameDeFora: string | undefined, permitirPrivado = false): IpClassificado {
  const ip = ipaddr.process(texto);
  if (ip.range() !== 'unicast' && !permitirPrivado) return { ip: texto, tipo: 'privado' };
  const faixa = FAIXAS.find((f) => f.faixa[0].kind() === ip.kind() && ip.match(f.faixa as [ipaddr.IPv4, number]));
  if (faixa) return { ip: texto, tipo: 'borda', provedor: faixa.provedor };
  if (cnameDeFora) {
    const provedor = plataformaDe(cnameDeFora);
    return provedor ? { ip: texto, tipo: 'borda', provedor } : { ip: texto, tipo: 'terceiro', provedor: dominioRaiz(cnameDeFora) ?? cnameDeFora };
  }
  return { ip: texto, tipo: 'direto' };
}
