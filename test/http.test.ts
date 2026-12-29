import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { ErroBloqueio } from '../src/rede/http.js';
import { cliente, paginas, servidor } from './ajuda.js';

describe('ClienteHttp', () => {
  it('usa o IP do resolvedor e envia Host e User-Agent próprios', async () => {
    let visto: Record<string, unknown> = {};
    const porta = await servidor((q, s) => { visto = q.headers; s.end('oi'); });
    const r = await cliente().pedir(`http://a.lab.test:${porta}/`);
    expect(r).toMatchObject({ status: 200, corpo: 'oi' });
    expect(visto.host).toBe(`a.lab.test:${porta}`);
    expect(visto['user-agent']).toMatch(/^scan-cli\/\d/);
  });
  it('recusa host fora dos autorizados', async () => {
    await expect(cliente().pedir('http://outro.com/')).rejects.toThrow(/fora do escopo/);
  });
  it('segue redirecionamento só dentro do domínio autorizado', async () => {
    const porta = await servidor((q, s) => {
      if (q.url === '/dentro') s.writeHead(302, { location: '/fim' }).end();
      else if (q.url === '/fora') s.writeHead(302, { location: 'http://outro.com/x' }).end();
      else s.end('fim');
    });
    const c = cliente();
    expect(await c.pedir(`http://a.lab.test:${porta}/dentro`, { seguir: true })).toMatchObject({ status: 200, corpo: 'fim' });
    expect(await c.pedir(`http://a.lab.test:${porta}/fora`, { seguir: true })).toMatchObject({ status: 302 });
    expect(await c.pedir(`http://a.lab.test:${porta}/dentro`)).toMatchObject({ status: 302 });
  });
  it('para em ciclo de redirecionamento', async () => {
    const porta = await servidor((_q, s) => s.writeHead(302, { location: '/' }).end());
    expect((await cliente().pedir(`http://a.lab.test:${porta}/`, { seguir: true })).status).toBe(302);
  });
  it('corta o corpo no limite', async () => {
    const porta = await servidor((_q, s) => s.end('x'.repeat(100_000)));
    const r = await cliente().pedir(`http://a.lab.test:${porta}/`, { limite: 1000 });
    expect(r.truncado).toBe(true);
    expect(r.corpo.length).toBe(1000);
  });
  it('desiste no tempo limite mesmo se o corpo chega aos poucos', async () => {
    const porta = await servidor((_q, s) => { const t = setInterval(() => s.write('x'), 20); s.on('close', () => clearInterval(t)); });
    await expect(cliente({ tempoMs: 200 }).pedir(`http://a.lab.test:${porta}/`)).rejects.toThrow(/tempo/i);
  });
  it('abre gzip e limita o tamanho descompactado', async () => {
    const porta = await servidor((_q, s) => { s.writeHead(200, { 'content-encoding': 'gzip' }).end(gzipSync('a'.repeat(5_000_000))); });
    const r = await cliente().pedir(`http://a.lab.test:${porta}/`, { limite: 100_000 });
    expect(r.corpo.length).toBe(100_000);
    expect(r.truncado).toBe(true);
  });
  it('para de insistir depois de bloqueios seguidos', async () => {
    let n = 0;
    const porta = await servidor((_q, s) => { n++; s.writeHead(429).end(); });
    const c = cliente();
    for (let i = 0; i < 5; i++) await c.pedir(`http://a.lab.test:${porta}/`);
    await expect(c.pedir(`http://a.lab.test:${porta}/`)).rejects.toThrow(ErroBloqueio);
    expect(n).toBe(5);
  });
  it('uma resposta normal zera a contagem de bloqueios', async () => {
    let n = 0;
    const porta = await servidor((_q, s) => s.writeHead(++n % 3 === 0 ? 200 : 429).end());
    const c = cliente();
    for (let i = 0; i < 12; i++) await c.pedir(`http://a.lab.test:${porta}/`);
    expect(n).toBe(12);
  });
  it('respeita o intervalo entre requisições', async () => {
    const porta = await servidor(paginas({ '/': 'x' }));
    const c = cliente({ intervaloMs: 50 });
    const t = Date.now();
    await Promise.all(Array.from({ length: 5 }, () => c.pedir(`http://a.lab.test:${porta}/`)));
    expect(Date.now() - t).toBeGreaterThanOrEqual(190);
  });
  it('interrompe quando o sinal é acionado', async () => {
    const ac = new AbortController();
    const porta = await servidor(() => {});
    const p = cliente({ sinal: ac.signal }).pedir(`http://a.lab.test:${porta}/`);
    setTimeout(() => ac.abort(), 50);
    await expect(p).rejects.toThrow(/interrompida/i);
  });
});
