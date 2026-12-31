import type { IncomingHttpHeaders } from 'node:http';
import type { Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { iframeAberto, lerCsp, restringeScripts } from '../csp.js';
import { lerHtml, type Tag } from '../html.js';

const COOKIE_SESSAO = /sess|auth|token|jwt|sid\b|^sid|login|remember/i;
/** Cookies que o JavaScript da página precisa ler por projeto. */
const COOKIE_CSRF = /csrf|xsrf/i;

/** Headers que mostram a versão do servidor ou do framework. */
export function versoesEm(h: IncomingHttpHeaders): string[] {
  return ['server', 'x-powered-by', 'x-aspnet-version'].map((n) => [n, String(h[n] ?? '')] as const).filter(([, v]) => /\d+\.\d+/.test(v)).map(([n, v]) => `${n}: ${v}`);
}

export const web: Verificacao<Contexto> = {
  nome: 'Web',
  regras: ['csp-ausente', 'iframe-permitido', 'nosniff-ausente', 'referrer-ausente', 'versao-exposta', 'cookie-inseguro', 'conteudo-misto', 'listagem-diretorio'],
  aplicavel: ({ perfil: { tipo, redirecionaPara } }) =>
    tipo === 'web' || tipo === 'ambos' ? true : tipo === 'redireciona' ? `Redireciona para ${redirecionaPara}.` : 'Não há página web neste endereço.',

  async executar({ perfil, base, http, esquema }, col) {
    const h = perfil.raiz.headers;
    const { tags } = lerHtml(perfil.raiz.corpo);
    const metas = tags.filter((x) => x.nome === 'meta');
    const cspHeader = lerCsp([h['content-security-policy'] ?? []].flat().join(','));
    const csp = [...cspHeader, ...metas.filter((x) => x.attrs['http-equiv']?.toLowerCase() === 'content-security-policy').flatMap((x) => lerCsp(x.attrs.content ?? ''))];

    if (csp.some(restringeScripts)) col.passou('csp-ausente');
    else if (!csp.length) col.falhou('csp-ausente', { evidencia: 'A resposta não traz Content-Security-Policy.' });
    else {
      col.falhou('csp-ausente', {
        titulo: 'Content-Security-Policy não restringe scripts', impacto: 'A política existe, mas um script injetado ainda roda.',
        correcao: "Defina script-src sem 'unsafe-inline', * ou https:. Para scripts na própria página, use nonce ou hash.",
        evidencia: csp.map((p) => [...p].map(([nome, fontes]) => [nome, ...fontes].join(' ')).join('; ')).join('\n'),
      });
    }

    // A CSP da página não vale para iframes, e a do header tem prioridade sobre o X-Frame-Options.
    const iframes = cspHeader.map(iframeAberto).filter((x) => x !== undefined);
    const xfo = String(h['x-frame-options'] ?? '');
    if (iframes.length ? iframes.includes(false) : /^\s*(deny|sameorigin)\s*(,\s*\1\s*)*$/i.test(xfo)) col.passou('iframe-permitido');
    else {
      col.falhou('iframe-permitido', {
        evidencia: iframes.length ? 'O frame-ancestors da CSP aceita qualquer site.' : xfo ? `Os navegadores ignoram este valor de X-Frame-Options: ${xfo}` : 'Não há frame-ancestors na CSP nem X-Frame-Options.',
      });
    }

    if (/nosniff/i.test(String(h['x-content-type-options'] ?? ''))) col.passou('nosniff-ausente');
    else col.falhou('nosniff-ausente', { evidencia: 'A resposta não traz X-Content-Type-Options: nosniff.' });

    if (h['referrer-policy'] || metas.some((x) => x.attrs.name?.toLowerCase() === 'referrer')) col.passou('referrer-ausente');
    else col.falhou('referrer-ausente', { evidencia: 'A resposta não traz Referrer-Policy.' });

    const versoes = versoesEm(h);
    if (versoes.length) col.falhou('versao-exposta', { evidencia: versoes.join('\n') });
    else col.passou('versao-exposta');

    let cookies = 0;
    for (const c of h['set-cookie'] ?? []) {
      const nome = c.split('=')[0]!.trim();
      if (!COOKIE_SESSAO.test(nome) || COOKIE_CSRF.test(nome)) continue;
      const faltam = [!/;\s*secure/i.test(c) && 'Secure', !/;\s*httponly/i.test(c) && 'HttpOnly'].filter(Boolean);
      const semSameSite = !/;\s*samesite\s*=\s*(lax|strict)/i.test(c);
      if (!faltam.length && !semSameSite) continue;
      cookies++;
      col.falhou('cookie-inseguro', {
        local: nome,
        ...(!faltam.length && {
          gravidade: 'baixo', titulo: 'Cookie de sessão enviado a partir de outros sites', impacto: 'Outro site pode fazer pedidos usando a sessão do usuário.',
          correcao: 'Use SameSite=Lax ou Strict. Se o cookie precisa funcionar dentro de outros sites, mantenha None e proteja os formulários com token CSRF.',
        }),
        evidencia: `O cookie ${nome} não usa ${[...faltam, semSameSite && 'SameSite=Lax ou Strict'].filter(Boolean).join(' nem ')}.`,
      });
    }
    if (!cookies) col.passou('cookie-inseguro');

    const inseguros = esquema === 'https'
      ? tags.filter((x) => x.nome === 'script' || x.nome === 'iframe' || (x.nome === 'link' && x.attrs.rel === 'stylesheet'))
        .map((x) => x.attrs[x.nome === 'link' ? 'href' : 'src'] ?? '').filter((u) => /^http:\/\//i.test(u))
      : [];
    if (inseguros.length) col.falhou('conteudo-misto', { evidencia: inseguros.slice(0, 5).join('\n') });
    else col.passou('conteudo-misto');

    await listagem(tags, base, http, col);
  },
};

async function listagem(tags: Tag[], base: string, http: Contexto['http'], col: Parameters<typeof web.executar>[1]): Promise<void> {
  const pastas = new Set<string>();
  for (const { nome, attrs } of tags) {
    const endereco = attrs.src ?? (nome === 'link' ? attrs.href : undefined);
    if (endereco === undefined) continue;
    try {
      const u = new URL(endereco, `${base}/`);
      if (u.origin === new URL(base).origin && u.pathname.lastIndexOf('/') > 0) pastas.add(u.pathname.slice(0, u.pathname.lastIndexOf('/') + 1));
    } catch { /* endereço inválido na página */ }
  }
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
