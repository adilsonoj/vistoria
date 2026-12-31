import { describe, expect, it } from 'vitest';
import { classificar } from '../src/classificar.js';
import { executarVerificacao, type Verificacao } from '../src/coletor.js';
import type { Contexto } from '../src/contexto.js';
import type { Dns } from '../src/rede/dns.js';
import { api } from '../src/verificacoes/api.js';
import { dnsDoDominio, dnsDoHost } from '../src/verificacoes/dns.js';
import { paineis } from '../src/verificacoes/paineis.js';
import { vazamentos } from '../src/verificacoes/vazamentos.js';
import { web } from '../src/verificacoes/web.js';
import { cliente, dnsFalso, paginas, servidor, type Rota } from './ajuda.js';

const json = (o: unknown, extra: object = {}) => ({ headers: { 'content-type': 'application/json' }, corpo: JSON.stringify(o), ...extra });
const STRIPE = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';

async function contexto(rota: Rota, p: Partial<Contexto> = {}): Promise<Contexto> {
  const porta = await servidor(rota);
  const http = cliente();
  const base = `http://a.lab.test:${porta}`;
  return {
    dominio: 'lab.test', host: 'a.lab.test', ip: '127.0.0.1', porta, esquema: 'http', base, http, cnames: [],
    alvo: { host: 'a.lab.test', porta }, dns: dnsFalso(), perfil: await classificar(http, base, '/'),
    nmap: async () => ({ codigo: null, saida: '', erro: '', fim: 'ausente' }), ...p,
  };
}
const rodar = async (v: Verificacao<Contexto>, rota: Rota, p?: Partial<Contexto>) => {
  const ctx = await contexto(rota, p);
  return executarVerificacao(v, ctx, ctx.alvo);
};
const regras = (c: { achados: { regra: string }[] }) => [...new Set(c.achados.map((a) => a.regra))].sort();
const SPA = '<!doctype html><html><head><title>App</title></head><body><div id="root"></div></body></html>';
const spa: Rota = (_q, s) => { s.writeHead(200, { 'content-type': 'text/html' }).end(SPA); };

describe('classificar', () => {
  const tipo = async (rota: Rota) => (await contexto(rota)).perfil.tipo;
  it('web', async () => expect(await tipo(paginas({ '/': SPA }))).toBe('web'));
  it('SPA que responde 200 para tudo é só web', async () => expect(await tipo(spa)).toBe('web'));
  it('API por JSON na raiz', async () => expect(await tipo(paginas({ '/': json({ ok: true }) }))).toBe('api'));
  it('API por erro em JSON', async () => expect(await tipo((_q, s) => { s.writeHead(404, { 'content-type': 'application/json' }).end('{"message":"Not Found"}'); })).toBe('api'));
  it('API Express sem rota na raiz', async () => expect(await tipo((q, s) => { s.writeHead(404, { 'content-type': 'text/html' }).end(`<pre>Cannot GET ${q.url}</pre>`); })).toBe('api'));
  it('web com API', async () => expect(await tipo(paginas({ '/': SPA, '/openapi.json': json({ openapi: '3.0.0', paths: {} }) }))).toBe('ambos'));
  it('404 do proxy é indefinido', async () => expect(await tipo(paginas({}))).toBe('indefinido'));
  it('redirecionamento para outro host', async () => {
    expect(await tipo((_q, s) => { s.writeHead(301, { location: 'https://outro.com/' }).end(); })).toBe('redireciona');
  });
});

describe('web', () => {
  it('acusa headers ausentes, versão, cookie de sessão, conteúdo misto e listagem', async () => {
    const c = await rodar(web, paginas({
      '/': { headers: { server: 'nginx/1.18.0', 'set-cookie': ['sessionid=abc123def; Path=/', 'tema=claro'] }, corpo: '<html><body><script src="http://x.com/a.js"></script><img src="/uploads/a.png"></body></html>' },
      '/uploads/': '<html><title>Index of /uploads/</title></html>',
    }), { esquema: 'https' });
    expect(regras(c)).toEqual(['conteudo-misto', 'cookie-inseguro', 'csp-ausente', 'iframe-permitido', 'listagem-diretorio', 'nosniff-ausente', 'referrer-ausente', 'versao-exposta']);
    expect(c.achados.filter((a) => a.regra === 'cookie-inseguro')).toHaveLength(1);
    expect(JSON.stringify(c.achados)).not.toContain('abc123def');
  });
  it('não acusa um site bem configurado', async () => {
    const c = await rodar(web, paginas({ '/': { corpo: SPA, headers: {
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
      server: 'nginx', 'set-cookie': '__Host-sessao=x; Secure; HttpOnly; SameSite=Lax; Path=/' } } }));
    expect(regras(c)).toEqual([]);
    expect(c.execucoes.every((e) => e.status === 'passou')).toBe(true);
  });
  describe('headers presentes, mas fracos', () => {
    const achados = async (headers: Record<string, string | string[]>, corpo = SPA) => (await rodar(web, paginas({ '/': { corpo, headers } }))).achados;
    const csp = async (v: string) => (await achados({ 'content-security-policy': v })).some((a) => a.regra === 'csp-ausente');
    it.each([
      "default-src *", "default-src 'self' 'unsafe-inline'", "script-src https:", "script-src 'self' data:", "frame-ancestors 'none'",
      "default-src 'self'; script-src *", "script-src 'nonce-abc' https:", "script-src 'self'; script-src-elem *", "SCRIPT-SRC 'UNSAFE-INLINE'",
    ])('CSP que não restringe scripts é acusada: %s', async (v) => expect(await csp(v)).toBe(true));
    it.each([
      "default-src 'self'", "default-src 'none'", "script-src 'self' https://cdn.exemplo.com", "script-src 'nonce-abc' 'unsafe-inline'", "script-src 'sha256-abc=' 'unsafe-inline'",
      "script-src 'strict-dynamic' 'nonce-abc' https: 'unsafe-inline'", "default-src *; script-src 'self'", "upgrade-insecure-requests, default-src 'self'",
    ])('CSP que restringe scripts é aceita: %s', async (v) => expect(await csp(v)).toBe(false));
    it('usa a CSP da página quando o header não restringe scripts', async () => {
      const a = await achados({ 'content-security-policy': "frame-ancestors 'none'" }, `<meta http-equiv="content-security-policy" content="default-src 'self'">`);
      expect(a.map((x) => x.regra)).not.toContain('csp-ausente');
    });
    it.each([
      [{ 'content-security-policy': 'frame-ancestors *' }, true], [{ 'content-security-policy': 'frame-ancestors https:' }, true],
      [{ 'content-security-policy': 'frame-ancestors *', 'x-frame-options': 'DENY' }, true], [{ 'x-frame-options': 'ALLOW-FROM https://a.com' }, true],
      [{ 'content-security-policy': "frame-ancestors 'self' https://a.com" }, false], [{ 'x-frame-options': 'sameorigin' }, false],
    ])('iframe: %j', async (h, acusa) => expect((await achados(h as Record<string, string>)).some((a) => a.regra === 'iframe-permitido')).toBe(acusa));
    it.each([
      ['sid=1; Secure; HttpOnly', 'baixo'], ['sid=1; Secure; HttpOnly; SameSite=None', 'baixo'], ['sid=1; Secure; SameSite=Lax', 'medio'],
      ['sid=1; HttpOnly', 'medio'], ['sid=1; Secure; HttpOnly; SameSite=Strict', undefined],
    ])('cookie: %s', async (c, gravidade) => expect((await achados({ 'set-cookie': c })).find((a) => a.regra === 'cookie-inseguro')?.gravidade).toBe(gravidade));
  });
  it.each([['web', web], ['vazamentos', vazamentos]] as const)('página com tags muito aninhadas não trava: %s', async (_n, v) => {
    const ctx = await contexto(paginas({ '/': '<div>'.repeat(30_000) }));
    const t = Date.now();
    await executarVerificacao(v, ctx, ctx.alvo);
    expect(Date.now() - t).toBeLessThan(1500);
  });
  it('não se aplica a API', async () => {
    const c = await rodar(web, paginas({ '/': json({}) }));
    expect(c.execucoes.every((e) => e.status === 'nao_aplicavel')).toBe(true);
  });
});

describe('vazamentos', () => {
  it('acha arquivos expostos e mascara os segredos', async () => {
    const c = await rodar(vazamentos, paginas({
      '/': `<html><body><script src="/app.js"></script></body></html>`,
      '/.env': 'APP_NAME=x\nDB_PASSWORD=super-secreta-123',
      '/.git/HEAD': 'ref: refs/heads/main\n',
      '/backup.sql': '-- PostgreSQL database dump\nCREATE TABLE x();',
      '/backup.zip': { corpo: Buffer.from([0x50, 0x4b, 3, 4, 0, 0]) },
      '/docker-compose.yml': 'services:\n  db:\n    image: postgres\n',
      '/actuator/env': json({ activeProfiles: [], propertySources: [] }),
      '/app.js': { headers: { 'content-type': 'text/javascript' }, corpo: `var k="${STRIPE}";\n//# sourceMappingURL=app.js.map` },
      '/app.js.map': json({ version: 3, sources: ['a.ts'], mappings: 'AAAA' }),
    }));
    expect(regras(c)).toEqual(['actuator-exposto', 'arquivo-config-exposto', 'backup-exposto', 'env-exposto', 'git-exposto', 'segredo-em-js', 'source-map']);
    expect(c.achados.find((a) => a.local === '/backup.sql')!.gravidade).toBe('critico');
    expect(c.achados.find((a) => a.local === '/backup.zip')!.gravidade).toBe('alto');
    expect(JSON.stringify(c.achados)).not.toMatch(new RegExp(`super-secreta|${STRIPE}`));
  });
  it('não acusa nada em SPA que responde 200 para tudo', async () => {
    const c = await rodar(vazamentos, spa);
    expect(c.achados).toEqual([]);
    expect(c.execucoes.filter((e) => e.status === 'inconclusivo')).toEqual([]);
  });
  it('não acusa quando tudo responde o mesmo texto que parece .env', async () => {
    const c = await rodar(vazamentos, (_q, s) => { s.writeHead(200, { 'content-type': 'text/plain' }).end('STATUS=ok'); });
    expect(c.achados).toEqual([]);
  });
  it('.env sem segredo reconhecido é alto', async () => {
    const c = await rodar(vazamentos, paginas({ '/': SPA, '/.env': 'VITE_TITULO=Loja\nVITE_COR=azul' }));
    expect(c.achados).toMatchObject([{ regra: 'env-exposto', gravidade: 'alto' }]);
  });
  it('bloqueio no meio vira inconclusivo, não aprovado', async () => {
    let n = 0;
    const c = await rodar(vazamentos, (_q, s) => { if (++n > 30) s.writeHead(429).end(); else s.writeHead(200, { 'content-type': 'text/html' }).end(SPA); });
    expect(c.execucoes.some((e) => e.status === 'inconclusivo')).toBe(true);
  });
});

describe('api', () => {
  const doc = {
    openapi: '3.0.0', security: [{ bearer: [] }],
    paths: {
      '/usuarios': { get: {} }, '/privado': { get: {} }, '/publico': { get: { security: [] } }, '/usuarios/{id}': { get: {} },
      '/busca': { get: { parameters: [{ name: 'q', required: true }] } }, '/logout': { get: {} }, '/jobs/run': { get: {} }, '/criar': { post: {} },
    },
  };
  it('acusa documentação, CORS, stack trace e endpoint protegido aberto', async () => {
    const chamados: string[] = [];
    const c = await rodar(api, (q, s) => {
      chamados.push(`${q.method} ${q.url}`);
      const cors = q.headers.origin ? { 'access-control-allow-origin': q.headers.origin, 'access-control-allow-credentials': 'true' } : {};
      const r = (st: number, o: unknown) => s.writeHead(st, { 'content-type': 'application/json', ...cors }).end(JSON.stringify(o));
      if (q.url === '/') r(200, { ok: true });
      else if (q.url === '/openapi.json') r(200, doc);
      else if (q.url === '/usuarios') r(200, [{ nome: 'Fulana de Tal' }]);
      else if (q.url === '/privado') r(401, {});
      else r(404, { stack: 'Error: x\n    at Object.<anonymous> (/app/src/index.js:10:5)' });
    });
    expect(regras(c)).toEqual(['api-sem-autenticacao', 'cors-permissivo', 'limite-nao-observado', 'openapi-publico', 'stack-trace']);
    expect(c.achados.find((a) => a.regra === 'cors-permissivo')!.gravidade).toBe('alto');
    expect(c.achados.filter((a) => a.regra === 'api-sem-autenticacao').map((a) => a.local)).toEqual(['GET /usuarios']);
    expect(JSON.stringify(c.achados)).not.toContain('Fulana');
    for (const proibido of ['/logout', '/jobs/run', '/criar', '/busca', '/publico']) expect(chamados.join()).not.toContain(proibido);
  });
  it('testa também o endereço que não se identificou como web nem API', async () => {
    const c = await rodar(api, (q, s) => {
      s.writeHead(401, { 'content-type': 'text/plain', 'access-control-allow-origin': q.headers.origin ?? '', 'access-control-allow-credentials': 'true' }).end('Unauthorized');
    });
    expect(c.achados.find((a) => a.regra === 'cors-permissivo')).toMatchObject({ gravidade: 'alto' });
  });
  it('acusa a versão do servidor, inclusive a que só aparece nos erros', async () => {
    const c = await rodar(api, (q, s) => { s.writeHead(q.url === '/' ? 200 : 404, { 'content-type': 'application/json', ...(q.url !== '/' && { 'x-powered-by': 'PHP/8.1.2' }) }).end('{}'); });
    expect(c.achados.find((a) => a.regra === 'versao-exposta-api')).toMatchObject({ categoria: 'api', gravidade: 'baixo', evidencia: 'x-powered-by: PHP/8.1.2' });
  });
  it('em endereço web com API, a versão é acusada uma vez só, pela verificação web', async () => {
    const rota = paginas({ '/': { corpo: SPA, headers: { server: 'nginx/1.18.0' } }, '/openapi.json': json({ openapi: '3.0.0', paths: {} }) });
    expect((await rodar(api, rota)).execucoes.find((e) => e.regra === 'versao-exposta-api')!.status).toBe('nao_aplicavel');
    expect(regras(await rodar(web, rota))).toContain('versao-exposta');
  });
  describe('CORS fora da raiz', () => {
    const comCors = (caminhos: string[], credenciais: boolean): Rota => (q, s) => {
      const abre = caminhos.includes(q.url!) && q.headers.origin;
      s.writeHead(q.url === '/openapi.json' ? 200 : 404, { 'content-type': 'application/json', ...(abre && { 'access-control-allow-origin': q.headers.origin, ...(credenciais && { 'access-control-allow-credentials': 'true' }) }) })
        .end(q.url === '/openapi.json' ? JSON.stringify(doc) : '{}');
    };
    const cors = async (rota: Rota) => (await rodar(api, rota)).achados.filter((a) => a.regra === 'cors-permissivo');
    it.each(['/api', '/usuarios', '/openapi.json'])('acha em %s', async (caminho) => {
      const a = await cors(comCors([caminho], true));
      expect(a).toMatchObject([{ gravidade: 'alto' }]);
      expect(a[0]!.evidencia).toContain(caminho);
    });
    it('vários caminhos viram um achado só, com a pior gravidade', async () => {
      const a = await cors((q, s) => (q.url === '/privado' ? comCors(['/privado'], true) : comCors(['/api', '/usuarios'], false))(q, s));
      expect(a).toMatchObject([{ gravidade: 'alto' }]);
      expect(a[0]!.evidencia).toContain('/privado');
      expect(a[0]!.evidencia).not.toContain('/usuarios');
    });
    it('falha em um dos caminhos deixa o teste inconclusivo', async () => {
      const c = await rodar(api, (q, s) => { if (q.url === '/api') { q.socket.destroy(); return; } comCors([], false)(q, s); });
      expect(c.execucoes.find((e) => e.regra === 'cors-permissivo')!.status).toBe('inconclusivo');
      expect(c.execucoes.find((e) => e.regra === 'stack-trace')!.status).toBe('passou');
    });
  });
  it('não se aplica a página web sem API', async () => {
    expect((await rodar(api, spa)).execucoes.every((e) => e.status === 'nao_aplicavel')).toBe(true);
  });
  it.each([
    ['parâmetros inválidos', { '/x': { get: { parameters: {} } } }],
    ['caminho que mudaria o host', { '@outro.com/x': { get: {} } }],
  ])('documentação hostil não atrapalha os outros testes: %s', async (_n, paths) => {
    const c = await rodar(api, paginas({ '/': json({}), '/openapi.json': json({ ...doc, paths }) }));
    const status = Object.fromEntries(c.execucoes.map((e) => [e.regra, e.status]));
    expect(status).toMatchObject({ 'cors-permissivo': 'passou', 'stack-trace': 'passou' });
    expect(status['api-sem-autenticacao']).not.toBe('passou');
  });
  it('data em JSON não é stack trace', async () => {
    const c = await rodar(api, (_q, s) => { s.writeHead(404, { 'content-type': 'application/json' }).end('{"message":"Not found at /x","timestamp":"2026-12-29T18:57:38Z"}'); });
    expect(regras(c)).not.toContain('stack-trace');
  });
  it('corpo hostil não trava a busca por stack trace', async () => {
    const t = Date.now();
    await rodar(api, (_q, s) => { s.writeHead(500, { 'content-type': 'application/json' }).end('at '.repeat(300_000)); });
    expect(Date.now() - t).toBeLessThan(4000);
  });
  it('erro ao procurar documentação não derruba o host e fica inconclusivo', async () => {
    const c = await rodar(api, (q, s) => {
      if (q.url === '/docs') { q.socket.destroy(); return; }
      s.writeHead(404, { 'content-type': 'application/json' }).end('{}');
    });
    expect(c.execucoes.find((e) => e.regra === 'openapi-publico')!.status).toBe('inconclusivo');
    expect(c.execucoes.find((e) => e.regra === 'stack-trace')!.status).toBe('passou');
  });
  it('acusa introspecção GraphQL', async () => {
    const c = await rodar(api, (q, s) => {
      if (q.url !== '/graphql' || q.method !== 'POST') { s.writeHead(404, { 'content-type': 'application/json' }).end('{}'); return; }
      let b = '';
      q.on('data', (d) => (b += d)).on('end', () => s.writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ data: b.includes('__schema') ? { __schema: { queryType: { name: 'Query' } } } : { __typename: 'Query' } })));
    });
    expect(regras(c)).toContain('graphql-introspeccao');
  });
  it('API limpa não gera achado além de informativo', async () => {
    const c = await rodar(api, (_q, s) => { s.writeHead(404, { 'content-type': 'application/json', 'ratelimit-limit': '100' }).end('{"message":"Not Found"}'); });
    expect(c.achados).toEqual([]);
  });
});

describe('painéis', () => {
  it.each([
    ['Traefik', { '/api/overview': json({ http: { routers: { total: 3 } } }) }, 'painel-sem-login'],
    ['Eureka', { '/': '<html><title>Eureka</title></html>' }, 'painel-sem-login'],
    ['Spring Config Server', { '/application/default': json({ name: 'application', profiles: ['default'], propertySources: [] }) }, 'painel-sem-login'],
    ['Docker', { '/version': json({ ApiVersion: '1.45', MinAPIVersion: '1.24' }) }, 'servico-sem-autenticacao'],
    ['Elasticsearch', { '/': json({ cluster_name: 'x', version: { lucene_version: '9' } }) }, 'servico-sem-autenticacao'],
    ['n8n', { '/': '<title>n8n.io - Workflow Automation</title>', '/rest/settings': json({ data: { userManagement: { showSetupOnFirstLoad: true } } }) }, 'painel-sem-login'],
    ['n8n', { '/': '<title>n8n.io - Workflow Automation</title>' }, 'painel-publico'],
    ['Keycloak', { '/admin/master/console/': '<title>Keycloak Administration Console</title>' }, 'painel-publico'],
  ])('%s', async (nome, mapa, regra) => {
    const c = await rodar(paineis, paginas(mapa as Parameters<typeof paginas>[0]));
    expect(c.achados).toMatchObject([{ regra, titulo: expect.stringContaining(nome) }]);
  });
  it('painel com senha no proxy não é acusado', async () => {
    const c = await rodar(paineis, (_q, s) => { s.writeHead(401, { 'www-authenticate': 'Basic realm="traefik"' }).end('401 Unauthorized'); });
    expect(c.achados).toEqual([]);
  });
  it('SPA não é confundida com painel', async () => expect((await rodar(paineis, spa)).achados).toEqual([]));
});

describe('dns', () => {
  const dominio = (dns: Dns) => executarVerificacao(dnsDoDominio, { dominio: 'x.com', dns }, { dominio: 'x.com' });
  it('acusa ausência de SPF, DMARC, CAA e DNSSEC', async () => {
    expect(regras(await dominio(dnsFalso({ ds: false })))).toEqual(['caa-ausente', 'dkim-nao-encontrado', 'dmarc-ausente', 'dnssec-ausente', 'spf-ausente']);
  });
  it('aceita configuração completa', async () => {
    const c = await dominio(dnsFalso({ ds: true, caa: { 'x.com': ['letsencrypt.org'] }, txt: {
      'x.com': ['v=spf1 include:_spf.google.com ~all'], '_dmarc.x.com': ['v=DMARC1; p=reject'], 'google._domainkey.x.com': ['v=DKIM1; p=abc'] } }));
    expect(c.achados).toEqual([]);
  });
  it('SPF permissivo falha e DMARC p=none é baixo', async () => {
    const c = await dominio(dnsFalso({ ds: true, txt: { 'x.com': ['v=spf1 +all'], '_dmarc.x.com': ['v=DMARC1; p=none'] } }));
    expect(c.achados.find((a) => a.regra === 'spf-ausente')).toBeTruthy();
    expect(c.achados.find((a) => a.regra === 'dmarc-ausente')).toMatchObject({ gravidade: 'baixo' });
  });
  it('erro de DNS é inconclusivo, não "ausente"', async () => {
    const c = await dominio(dnsFalso({ txt: { 'x.com': new Error('SERVFAIL') } }));
    expect(c.execucoes.find((e) => e.regra === 'spf-ausente')!.status).toBe('inconclusivo');
    expect(c.execucoes.find((e) => e.regra === 'dmarc-ausente')!.status).toBe('falhou');
    expect(c.execucoes.find((e) => e.regra === 'dnssec-ausente')!.status).toBe('inconclusivo');
  });
  const host = (dns: Dns, p: object) => executarVerificacao(dnsDoHost, { dns, host: 'p.x.com', cnames: [], ips: [], ...p }, { host: 'p.x.com' });
  it('CNAME para nome que não existe é órfão', async () => {
    const c = await host(dnsFalso({ inexistentes: ['app.herokuapp.com'] }), { cnames: ['app.herokuapp.com'] });
    expect(c.achados).toMatchObject([{ regra: 'cname-orfao', gravidade: 'alto', confianca: 'media' }]);
  });
  it('CNAME com página de "não existe" da plataforma é órfão', async () => {
    const c = await host(dnsFalso(), { cnames: ['x.github.io'], corpoRaiz: "There isn't a GitHub Pages site here." });
    expect(regras(c)).toEqual(['cname-orfao']);
  });
  it('acusa IP privado', async () => {
    const c = await host(dnsFalso(), { ips: [{ ip: '10.0.0.1', tipo: 'privado' }] });
    expect(regras(c)).toEqual(['ip-privado-no-dns']);
  });
});
