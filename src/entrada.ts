import { isIP } from 'node:net';
import { getDomain } from 'tldts';
import { ErroUso } from './erros.js';

export interface Entrada {
  host: string;
  dominio: string;
  /** `dominio` também descobre e varre os subdomínios. */
  alcance: 'dominio' | 'host';
  caminhoBase: string;
  porta?: number;
}

/** Considera a lista privada da PSL, para `app.vercel.app` não virar `vercel.app`. */
export function dominioRaiz(host: string): string | null {
  return getDomain(host, { allowPrivateDomains: true });
}

export function lerEntrada(texto: string): Entrada {
  const t = texto.trim();
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`);
  } catch {
    throw new ErroUso('Endereço inválido. Exemplo: scan https://api.exemplo.com.br');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new ErroUso('Use um endereço http ou https.');
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (isIP(host.replace(/^\[|\]$/g, ''))) throw new ErroUso('Informe um domínio, não um IP.');
  const dominio = dominioRaiz(host);
  if (!dominio || !hostValido(host)) throw new ErroUso('Endereço inválido. Informe um domínio completo, como exemplo.com.br.');
  return {
    host, dominio,
    alcance: host === dominio || host === `www.${dominio}` ? 'dominio' : 'host',
    caminhoBase: url.pathname.replace(/\/+$/, '') || '/',
    ...(url.port && { porta: Number(url.port) }),
  };
}

export function hostValido(host: string): boolean {
  return host.length <= 253 && host.split('.').every((p) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(p));
}
