import type { TlsOptions } from 'node:tls';
import { describe, expect, it } from 'vitest';
import { executarVerificacao } from '../src/coletor.js';
import type { Contexto } from '../src/contexto.js';
import { lerCifras, tlsHttps } from '../src/verificacoes/tls.js';
import { ANTIGO, certificado, cliente, paginas, servidor, servidorTcp, servidorTls } from './ajuda.js';

const xml = (t: Record<string, string[]>) => `<nmaprun><script id="ssl-enum-ciphers">${Object.entries(t).map(([v, cs]) =>
  `<table key="${v}"><table key="ciphers">${cs.map((c) => `<table><elem key="name">${c}</elem></table>`).join('')}</table></table>`).join('')}</script><finished exit="success"/></nmaprun>`;
const nmap = (saida: string) => async () => ({ codigo: 0, saida, erro: '', fim: 'normal' as const });

async function rodar(p: { hsts?: boolean | string; op?: TlsOptions; ca?: string; host?: string; cifras?: string; porta80?: number; resposta?: [number, string]; nomes?: string[] }) {
  const [status, corpo] = p.resposta ?? [200, ''];
  const porta = await servidorTls((s) => s.once('data', () => s.end(`HTTP/1.1 ${status} X\r\ncontent-length: ${corpo.length}\r\n${p.hsts ? `strict-transport-security: ${p.hsts === true ? 'max-age=31536000' : p.hsts}\r\n` : ''}\r\n${corpo}`)), p.op);
  const host = p.host ?? 'a.lab.test';
  const http = cliente({ tempoMs: 500 });
  const base = `https://${host}:${porta}`;
  const ctx = {
    dominio: 'lab.test', host, ip: '127.0.0.1', porta, esquema: 'https', base, http, alvo: { host, porta }, porta80: p.porta80 ?? 1,
    ...(p.nomes && { nomes: p.nomes }),
    perfil: { raiz: await http.pedir(base) }, nmap: nmap(p.cifras ?? xml({ 'TLSv1.3': ['TLS_AES_128_GCM_SHA256'] })), ...(p.ca && { ca: p.ca }),
  } as unknown as Contexto;
  const c = await executarVerificacao(tlsHttps, ctx, ctx.alvo);
  return { regras: c.achados.map((a) => a.regra).sort(), c };
}

describe('tls', () => {
  it('certificado confiável com HSTS e sem porta 80 não gera achado', async () => {
    const { regras, c } = await rodar({ hsts: true, ca: certificado().cert });
    expect(regras).toEqual([]);
    expect(c.execucoes.every((e) => e.status === 'passou')).toBe(true);
  });
  it('acusa autoassinado e HSTS ausente', async () => {
    expect((await rodar({})).regras).toEqual(['certificado-invalido', 'hsts-ausente']);
  });
  it.each([['max-age=1', 'baixo'], ['max-age=15551999', 'baixo'], ['max-age=0', 'medio'], ['max-age=15552000', undefined], ['max-age="31536000"; includeSubDomains', undefined]])(
    'HSTS com %s', async (hsts, gravidade) => {
      const { c } = await rodar({ hsts, ca: certificado().cert });
      expect(c.achados.find((a) => a.regra === 'hsts-ausente')?.gravidade).toBe(gravidade);
    });
  it.each(['TLSv1', 'TLSv1.1'] as const)('lê o certificado e o HSTS de servidor que só aceita %s', async (v) => {
    const { regras, c } = await rodar({ hsts: true, ca: certificado().cert, op: ANTIGO(v), cifras: xml({ [v === 'TLSv1' ? 'TLSv1.0' : v]: ['TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA'] }) });
    expect(regras).toEqual(['tls-antigo']);
    expect(c.execucoes.filter((e) => e.status === 'inconclusivo')).toEqual([]);
  });
  it('acusa nome errado', async () => {
    const { c } = await rodar({ hsts: true, ca: certificado().cert, host: 'a.b.lab.test' });
    expect(c.achados[0]).toMatchObject({ regra: 'certificado-invalido', evidencia: expect.stringMatching(/outro endereço/) });
  });
  it('acusa TLS antigo e cifra fraca', async () => {
    const { regras } = await rodar({ hsts: true, ca: certificado().cert, cifras: xml({ 'TLSv1.0': ['TLS_RSA_WITH_3DES_EDE_CBC_SHA'], 'TLSv1.2': ['TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'] }) });
    expect(regras).toEqual(['cifra-fraca', 'tls-antigo']);
  });
  it('acusa HTTP que entrega conteúdo e aceita o que redireciona', async () => {
    const aberta = await servidor(paginas({ '/': 'conteúdo' }));
    const redir = await servidor((_q, s) => s.writeHead(301, { location: 'https://outro.com/' }).end());
    expect((await rodar({ hsts: true, ca: certificado().cert, porta80: aberta })).regras).toEqual(['http-sem-redirecionamento']);
    expect((await rodar({ hsts: true, ca: certificado().cert, porta80: redir })).regras).toEqual([]);
  });
  it('só aprova o HTTP fechado; sem resposta é inconclusivo', async () => {
    const muda = await servidorTcp(() => {});
    const { c } = await rodar({ hsts: true, ca: certificado().cert, porta80: muda });
    expect(c.execucoes.find((e) => e.regra === 'http-sem-redirecionamento')!.status).toBe('inconclusivo');
  });
  it('acusa a mesma API servida em HTTP e HTTPS, mesmo com 401 na raiz', async () => {
    const porta80 = await servidor((_q, s) => { s.writeHead(401).end('{"erro":"login"}'); });
    const { regras } = await rodar({ hsts: true, ca: certificado().cert, porta80, resposta: [401, '{"erro":"login"}'] });
    expect(regras).toEqual(['http-sem-redirecionamento']);
  });
  it('404 genérico do proxy em HTTP não é acusado', async () => {
    const porta80 = await servidor((_q, s) => { s.writeHead(404).end('404 page not found\n'); });
    expect((await rodar({ hsts: true, ca: certificado().cert, porta80, resposta: [404, '404 page not found\n'] })).regras).toEqual([]);
  });
  it('em porta extra, aceita certificado válido para outro host do mesmo IP', async () => {
    const { regras } = await rodar({ hsts: true, ca: certificado().cert, host: 'a.b.lab.test', nomes: ['a.b.lab.test', 'c.lab.test'] });
    expect(regras).toEqual([]);
  });
  it('sem nmap, TLS antigo e cifras ficam como não executados', async () => {
    expect(lerCifras('')).toBeNull();
  });
});
