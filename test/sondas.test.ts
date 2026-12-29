import { connect, type Socket } from 'node:net';
import { TLSSocket } from 'node:tls';
import { describe, expect, it } from 'vitest';
import { detectarHttp, mensagemMongo, sondar as sondarTodos } from '../src/rede/sondas.js';
import { certificado, paginas, servidor, servidorTcp, servidorTls } from './ajuda.js';

const op = { ip: '127.0.0.1', nomes: [] as string[], tempoMs: 400 };
const sondar = async (...a: Parameters<typeof sondarTodos>) => (await sondarTodos(...a))[0] ?? { estado: 'sem-resposta' };
/** Responde a cada mensagem recebida com a próxima resposta da lista. */
const roteiro = (...respostas: (string | Buffer)[]) => (s: Socket) => { let i = 0; s.on('data', () => { const r = respostas[i++]; if (r !== undefined) s.write(r); }); };

// O Traefik aceita TLS em qualquer porta e responde 404 quando não há rota.
const duplo = async (tlsStatus: number, httpStatus: number) => {
  const resposta = (st: number) => `HTTP/1.1 ${st} X\r\ncontent-length: 0\r\n\r\n`;
  const interno = await servidorTls((t) => t.once('data', () => t.end(resposta(tlsStatus))));
  return servidorTcp((s) => s.once('data', (d: Buffer) => {
    if (d[0] !== 0x16) { s.end(resposta(httpStatus)); return; }
    const destino = connect(interno, '127.0.0.1').on('error', () => s.destroy());
    destino.write(d);
    s.pipe(destino).pipe(s);
  }));
};

describe('sondar', () => {
  it('Redis sem senha está aberto', async () => {
    const porta = await servidorTcp(roteiro('+PONG\r\n'));
    expect(await sondar('redis', { ...op, porta })).toMatchObject({ estado: 'sem-senha' });
  });
  it.each(['-NOAUTH Authentication required.\r\n', '-DENIED Redis is running in protected mode\r\n'])('Redis que recusa comando exige senha: %s', async (r) => {
    const porta = await servidorTcp(roteiro(r));
    expect(await sondar('redis', { ...op, porta })).toMatchObject({ estado: 'exige-senha' });
  });
  it('proxy que aceita e fecha não é serviço exposto', async () => {
    const porta = await servidorTcp((s) => s.end());
    for (const p of ['redis', 'postgres', 'mongodb', 'mysql', 'amqp', 'memcached'] as const) {
      expect(await sondar(p, { ...op, porta })).toMatchObject({ estado: 'sem-resposta' });
    }
  });
  it('porta que fica muda não é serviço exposto', async () => {
    const porta = await servidorTcp(() => {});
    expect(await sondar('postgres', { ...op, porta })).toMatchObject({ estado: 'sem-resposta' });
  });
  it('outro protocolo na porta não é confundido', async () => {
    const porta = await servidor(paginas({ '/': 'oi' }));
    for (const p of ['redis', 'postgres', 'mongodb', 'mysql', 'amqp', 'memcached'] as const) {
      expect(await sondar(p, { ...op, porta })).toMatchObject({ estado: 'sem-resposta' });
    }
  });
  const erroPg = Buffer.from('E\0\0\0\x40SFATAL\0C0A000\0Munsupported frontend protocol 9.0\0\0');
  it('Postgres sem TLS que responde ao protocolo está exposto', async () => {
    const porta = await servidorTcp(roteiro('N', erroPg));
    expect(await sondar('postgres', { ...op, porta })).toMatchObject({ estado: 'exige-senha' });
  });
  it('Postgres atrás de proxy TLS: só conta se o banco responde depois do TLS', async () => {
    const proxy = (dentro: (s: TLSSocket) => void) => servidorTcp((s) => s.once('data', () => {
      s.write('S');
      const t = new TLSSocket(s, { isServer: true, ...certificado() });
      t.on('error', () => {});
      dentro(t);
    }));
    const liberado = await proxy((t) => t.once('data', () => t.write(erroPg)));
    const bloqueado = await proxy((t) => t.once('data', () => t.end()));
    expect(await sondar('postgres', { ...op, nomes: ['db.lab.test'], porta: liberado })).toMatchObject({ estado: 'exige-senha' });
    expect(await sondar('postgres', { ...op, nomes: ['db.lab.test'], porta: bloqueado })).toMatchObject({ estado: 'sem-resposta' });
  });
  it('Redis publicado por TLS com SNI é encontrado pelo nome certo', async () => {
    const porta = await servidorTls((t) => { if (t.servername === 'redis.lab.test') roteiro('+PONG\r\n')(t); else t.destroy(); });
    expect(await sondar('redis', { ...op, nomes: ['a.lab.test', 'redis.lab.test'], porta })).toMatchObject({ estado: 'sem-senha', via: 'redis.lab.test' });
  });
  it('MySQL se apresenta ao conectar', async () => {
    const porta = await servidorTcp((s) => s.write(Buffer.concat([Buffer.from([0x4a, 0, 0, 0, 10]), Buffer.from('8.0.36\0')])));
    expect(await sondar('mysql', { ...op, porta })).toMatchObject({ estado: 'exige-senha' });
  });
  it('MySQL que recusa o nosso IP não está acessível', async () => {
    const porta = await servidorTcp((s) => s.end(Buffer.concat([Buffer.from([0x45, 0, 0, 0, 0xff, 0x6a, 0x04]), Buffer.from("Host '1.2.3.4' is not allowed to connect")])));
    expect(await sondar('mysql', { ...op, porta })).toMatchObject({ estado: 'sem-resposta' });
  });
  it('MongoDB sem senha lista bancos; com senha recusa', async () => {
    const aberto = await servidorTcp(roteiro(mensagemMongo({ ok: 1, isWritablePrimary: true }), mensagemMongo({ ok: 1, databases: 'x' })));
    const fechado = await servidorTcp(roteiro(mensagemMongo({ ok: 1, isWritablePrimary: true }), mensagemMongo({ ok: 0, codeName: 'Unauthorized' })));
    expect(await sondar('mongodb', { ...op, porta: aberto })).toMatchObject({ estado: 'sem-senha' });
    expect(await sondar('mongodb', { ...op, porta: fechado })).toMatchObject({ estado: 'exige-senha' });
  });
  it('memcached e AMQP', async () => {
    const m = await servidorTcp(roteiro('VERSION 1.6.21\r\n'));
    const a = await servidorTcp(roteiro(Buffer.from([1, 0, 0, 0, 0, 0, 5, 0, 10, 0, 10, 0])));
    expect(await sondar('memcached', { ...op, porta: m })).toMatchObject({ estado: 'sem-senha' });
    expect(await sondar('amqp', { ...op, porta: a })).toMatchObject({ estado: 'exige-senha' });
  });
  it('serviço que fala primeiro (FTP, VNC, Telnet) é reconhecido pela saudação', async () => {
    const porta = await servidorTcp((s) => s.write('220 ProFTPD\r\n'));
    expect(await sondar('saudacao', { ...op, porta })).toMatchObject({ estado: 'exige-senha', detalhe: expect.stringContaining('ProFTPD') });
  });
});

describe('vários nomes no mesmo IP', () => {
  const nomes = Array.from({ length: 70 }, (_, i) => `h${i}.lab.test`);
  it('acha o banco publicado no último de 70 nomes', async () => {
    const porta = await servidorTls((t) => { if (t.servername === 'h69.lab.test') roteiro('+PONG\r\n')(t); else t.destroy(); });
    expect(await sondar('redis', { ...op, nomes, porta })).toMatchObject({ estado: 'sem-senha', via: 'h69.lab.test' });
  });
  it('não para no primeiro nome que responde', async () => {
    const porta = await servidorTls((t) => roteiro(t.servername === 'h5.lab.test' ? '+PONG\r\n' : '-NOAUTH x\r\n')(t));
    const r = await sondarTodos('redis', { ...op, nomes: nomes.slice(0, 8), porta });
    expect(r).toHaveLength(8);
    expect(r.find((x) => x.estado === 'sem-senha')).toMatchObject({ via: 'h5.lab.test' });
  });
});

describe('detectarHttp', () => {
  it('na porta HTTPS, fica com HTTPS mesmo se a raiz responde 404 e o HTTP puro também', async () => {
    expect(await detectarHttp({ ...op, nomes: ['a.lab.test'], porta: await duplo(404, 301), preferir: 'https' })).toMatchObject({ esquema: 'https' });
  });
  it('na porta HTTP, fica com HTTP mesmo se o proxy aceita TLS', async () => {
    expect(await detectarHttp({ ...op, nomes: ['a.lab.test'], porta: await duplo(404, 404), preferir: 'http' })).toMatchObject({ esquema: 'http' });
    expect(await detectarHttp({ ...op, nomes: ['a.lab.test'], porta: await duplo(200, 400), preferir: 'http' })).toMatchObject({ esquema: 'https' });
  });
  it('separa HTTP, HTTPS e outros', async () => {
    const h = await servidor(paginas({ '/': 'oi' }));
    const s = await servidorTls((t) => t.once('data', () => t.end('HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n')));
    const o = await servidorTcp(roteiro('+PONG\r\n'));
    expect(await detectarHttp({ ...op, porta: h })).toEqual({ esquema: 'http', status: 200 });
    expect(await detectarHttp({ ...op, nomes: ['a.lab.test'], porta: s })).toEqual({ esquema: 'https', status: 200 });
    expect(await detectarHttp({ ...op, porta: o })).toBeNull();
  });
  it.each([[404, 301, 'http'], [404, 404, 'https'], [401, 404, 'https'], [403, 404, 'https'], [404, 400, 'https'], [200, 301, 'https'], [200, 200, 'https']])(
    'com TLS %i e HTTP %i na mesma porta, escolhe %s', async (a, b, esquema) => {
      expect(await detectarHttp({ ...op, nomes: ['a.lab.test'], porta: await duplo(a, b) })).toMatchObject({ esquema });
    });
});
