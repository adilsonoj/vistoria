import { randomBytes } from 'node:crypto';
import type { Perfil } from './contexto.js';
import { destinoDe, type ClienteHttp, type Resposta } from './rede/http.js';

const CAMINHOS_OPENAPI = [
  '/openapi.json', '/swagger.json', '/api-docs', '/v3/api-docs', '/v2/api-docs', '/swagger/v1/swagger.json', '/api/openapi.json',
  '/api/docs-json', '/docs-json', '/api-json', '/docs/json', '/documentation/json',
  '/docs', '/api/docs', '/swagger', '/swagger-ui/index.html', '/swagger-ui.html', '/documentation',
];

export const ehHtml = (r: Resposta) => /text\/html|application\/xhtml/.test(r.headers['content-type'] ?? '');
export function lerJson(r: Resposta): any {
  if (ehHtml(r)) return undefined;
  try { return JSON.parse(r.corpo); } catch { return undefined; }
}
const ehJson = (r: Resposta) => { const j = lerJson(r); return typeof j === 'object' && j !== null; };

export async function classificar(http: ClienteHttp, base: string, caminhoBase: string): Promise<Perfil> {
  let raiz = await http.pedir(`${base}/`, { seguir: true });
  const aleatoria = await http.pedir(`${base}/scan-${randomBytes(8).toString('hex')}`);
  const host = new URL(base).hostname;
  const destino = destinoDe(raiz, raiz.url)?.hostname ?? new URL(raiz.url).hostname;
  if (destino !== host) return { tipo: 'redireciona', raiz, aleatoria, redirecionaPara: destino };

  let jsonNaBase = ehJson(raiz);
  if (caminhoBase !== '/') {
    const r = await http.pedir(base + caminhoBase, { seguir: true });
    jsonNaBase ||= ehJson(r);
    if (new URL(r.url).hostname === host && !(ehHtml(raiz) && raiz.status < 400) && r.status < 400) raiz = r;
  }
  const prefixos = caminhoBase === '/' ? [''] : ['', caminhoBase];
  const openapi = await acharOpenapi(http, base, prefixos, aleatoria);
  const graphql = await acharGraphql(http, base, prefixos);

  const web = ehHtml(raiz) && raiz.status < 400;
  // O Express responde "Cannot GET /" quando não há rota na raiz.
  const api = jsonNaBase || ehJson(aleatoria) || !!openapi || !!graphql || /Cannot GET \//.test(raiz.corpo);
  return {
    tipo: web && api ? 'ambos' : web ? 'web' : api ? 'api' : 'indefinido', raiz, aleatoria,
    ...(openapi && { openapi }), ...(graphql && { graphql }),
  };
}

async function acharOpenapi(http: ClienteHttp, base: string, prefixos: string[], aleatoria: Resposta): Promise<Perfil['openapi']> {
  let interfaceWeb: Perfil['openapi'];
  for (const p of prefixos) {
    for (const c of CAMINHOS_OPENAPI) {
      const r = await http.pedir(base + p + c, { seguir: true });
      if (r.status !== 200 || r.corpo === aleatoria.corpo) continue;
      const doc = lerJson(r);
      if (doc?.paths && (doc.openapi || doc.swagger)) return { caminho: p + c, doc };
      if (!interfaceWeb && /swagger-ui|SwaggerUIBundle|<redoc|id="redoc|@scalar\/api-reference/i.test(r.corpo)) interfaceWeb = { caminho: p + c };
    }
  }
  return interfaceWeb;
}

async function acharGraphql(http: ClienteHttp, base: string, prefixos: string[]): Promise<Perfil['graphql']> {
  const consultar = async (caminho: string, query: string) =>
    lerJson(await http.pedir(base + caminho, { metodo: 'POST', headers: { 'content-type': 'application/json' }, corpo: JSON.stringify({ query }) }));
  for (const caminho of new Set(['/graphql', '/api/graphql', ...prefixos.map((p) => `${p}/graphql`)])) {
    const r = await consultar(caminho, '{__typename}');
    if (typeof r?.data?.__typename !== 'string') continue;
    const s = await consultar(caminho, '{__schema{queryType{name}}}');
    return { caminho, introspeccao: !!s?.data?.__schema?.queryType };
  }
  return undefined;
}
