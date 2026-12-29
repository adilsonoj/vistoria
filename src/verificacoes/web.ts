import { load } from 'cheerio';
import type { Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';

const COOKIE_SESSAO = /sess|auth|token|jwt|sid\b|^sid|login|remember/i;
/** Cookies que o JavaScript da página precisa ler por projeto. */
const COOKIE_CSRF = /csrf|xsrf/i;

export const web: Verificacao<Contexto> = {
  nome: 'Web',
  regras: ['csp-ausente', 'iframe-permitido', 'nosniff-ausente', 'referrer-ausente', 'versao-exposta', 'cookie-inseguro', 'conteudo-misto', 'listagem-diretorio'],
  aplicavel: ({ perfil: { tipo, redirecionaPara } }) =>
    tipo === 'web' || tipo === 'ambos' ? true : tipo === 'redireciona' ? `Redireciona para ${redirecionaPara}.` : 'Não há página web neste endereço.',

  async executar({ perfil, base, http, esquema }, col) {
    const h = perfil.raiz.headers;
    const $ = load(perfil.raiz.corpo);
    const csp = [h['content-security-policy']].flat().join(';') + ($('meta[http-equiv="Content-Security-Policy" i]').attr('content') ?? '');

    if (csp.replace(/;/g, '').trim()) col.passou('csp-ausente');
    else col.falhou('csp-ausente', { evidencia: 'A resposta não traz Content-Security-Policy.' });

    if (/frame-ancestors/i.test(String(h['content-security-policy'] ?? '')) || h['x-frame-options']) col.passou('iframe-permitido');
    else col.falhou('iframe-permitido', { evidencia: 'Não há frame-ancestors na CSP nem X-Frame-Options.' });

    if (/nosniff/i.test(String(h['x-content-type-options'] ?? ''))) col.passou('nosniff-ausente');
    else col.falhou('nosniff-ausente', { evidencia: 'A resposta não traz X-Content-Type-Options: nosniff.' });

    if (h['referrer-policy'] || $('meta[name="referrer" i]').length) col.passou('referrer-ausente');
    else col.falhou('referrer-ausente', { evidencia: 'A resposta não traz Referrer-Policy.' });

    const versoes = (['server', 'x-powered-by', 'x-aspnet-version'] as const)
      .map((n) => [n, String(h[n] ?? '')] as const).filter(([, v]) => /\d+\.\d+/.test(v)).map(([n, v]) => `${n}: ${v}`);
    if (versoes.length) col.falhou('versao-exposta', { evidencia: versoes.join('\n') });
    else col.passou('versao-exposta');

    let cookies = 0;
    for (const c of h['set-cookie'] ?? []) {
      const nome = c.split('=')[0]!.trim();
      if (!COOKIE_SESSAO.test(nome) || COOKIE_CSRF.test(nome)) continue;
      const faltam = [!/;\s*secure/i.test(c) && 'Secure', !/;\s*httponly/i.test(c) && 'HttpOnly'].filter(Boolean);
      if (!faltam.length) continue;
      cookies++;
      col.falhou('cookie-inseguro', { local: nome, evidencia: `O cookie ${nome} não usa ${faltam.join(' nem ')}.` });
    }
    if (!cookies) col.passou('cookie-inseguro');

    const inseguros = esquema === 'https'
      ? $('script[src^="http://" i], iframe[src^="http://" i], link[rel="stylesheet"][href^="http://" i]').map((_i, e) => $(e).attr('src') ?? $(e).attr('href')).get()
      : [];
    if (inseguros.length) col.falhou('conteudo-misto', { evidencia: inseguros.slice(0, 5).join('\n') });
    else col.passou('conteudo-misto');

    await listagem($, base, http, col);
  },
};

async function listagem($: ReturnType<typeof load>, base: string, http: Contexto['http'], col: Parameters<typeof web.executar>[1]): Promise<void> {
  const pastas = new Set<string>();
  $('[src], link[href]').each((_i, e) => {
    try {
      const u = new URL($(e).attr('src') ?? $(e).attr('href') ?? '', `${base}/`);
      if (u.origin === new URL(base).origin && u.pathname.lastIndexOf('/') > 0) pastas.add(u.pathname.slice(0, u.pathname.lastIndexOf('/') + 1));
    } catch { /* endereço inválido na página */ }
  });
  let achou = false;
  for (const pasta of ['/', ...[...pastas].slice(0, 8)]) {
    const r = await http.pedir(base + pasta);
    if (r.status === 200 && /<title>\s*(Index of |Directory listing for )/i.test(r.corpo)) {
      achou = true;
      col.falhou('listagem-diretorio', { local: pasta, evidencia: `${base}${pasta} mostra a lista de arquivos.` });
    }
  }
  if (!achou) col.passou('listagem-diretorio');
}
