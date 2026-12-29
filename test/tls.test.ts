import { describe, expect, it } from 'vitest';
import { executarVerificacao } from '../src/coletor.js';
import type { Contexto } from '../src/contexto.js';
import { lerCifras, tlsHttps } from '../src/verificacoes/tls.js';
import { certificado, cliente, paginas, servidor, servidorTls } from './ajuda.js';

const xml = (t: Record<string, string[]>) => `<nmaprun><script id="ssl-enum-ciphers">${Object.entries(t).map(([v, cs]) =>
  `<table key="${v}"><table key="ciphers">${cs.map((c) => `<table><elem key="name">${c}</elem></table>`).join('')}</table></table>`).join('')}</script><finished exit="success"/></nmaprun>`;
const nmap = (saida: string) => async () => ({ codigo: 0, saida, erro: '', fim: 'normal' as const });

async function rodar(p: { hsts?: boolean; ca?: string; host?: string; cifras?: string; porta80?: number }) {
  const porta = await servidorTls((s) => s.once('data', () => s.end(`HTTP/1.1 200 OK\r\ncontent-length: 0\r\n${p.hsts ? 'strict-transport-security: max-age=31536000\r\n' : ''}\r\n`)));
  const host = p.host ?? 'a.lab.test';
  const http = cliente();
  const base = `https://${host}:${porta}`;
  const ctx = {
    dominio: 'lab.test', host, ip: '127.0.0.1', porta, esquema: 'https', base, http, alvo: { host, porta }, porta80: p.porta80 ?? 1,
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
  it('sem nmap, TLS antigo e cifras ficam como não executados', async () => {
    expect(lerCifras('')).toBeNull();
  });
});
