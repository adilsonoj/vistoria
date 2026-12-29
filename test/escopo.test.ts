import { describe, expect, it } from 'vitest';
import { classificarHost } from '../src/escopo.js';
import { dnsFalso } from './ajuda.js';

const autorizados = ['exemplo.com.br'];
const h = 'x.exemplo.com.br';

describe('classificarHost', () => {
  it.each([
    ['direto por registro A', { a: { [h]: ['8.8.4.4'] } }, 'direto'],
    ['direto por CNAME interno', { a: { [h]: ['8.8.4.4'] }, cname: { [h]: ['srv.exemplo.com.br'] } }, 'direto'],
    ['borda por IP', { a: { [h]: ['104.16.1.1'] } }, 'borda'],
    ['borda por IPv6', { aaaa: { [h]: ['2606:4700::1'] } }, 'borda'],
    ['borda por CNAME', { a: { [h]: ['8.8.4.4'] }, cname: { [h]: ['cname.vercel-dns.com'] } }, 'borda'],
    ['terceiro', { a: { [h]: ['8.8.4.4'] }, cname: { [h]: ['cliente.helpdesk.com'] } }, 'terceiro'],
    ['terceiro no segundo salto', { a: { [h]: ['8.8.4.4'] }, cname: { [h]: ['b.exemplo.com.br'], 'b.exemplo.com.br': ['lb.outro.com'] } }, 'terceiro'],
    ['privado', { a: { [h]: ['10.0.0.5'] } }, 'privado'],
    ['loopback', { a: { [h]: ['127.0.0.1'] } }, 'privado'],
    ['metadados de nuvem', { a: { [h]: ['169.254.169.254'] } }, 'privado'],
    ['IPv4 dentro de IPv6', { aaaa: { [h]: ['::ffff:10.0.0.1'] } }, 'privado'],
  ])('%s', async (_n, dns, tipo) => {
    const r = await classificarHost(h, { dns: dnsFalso(dns), autorizados });
    expect(r.ips.map((i) => i.tipo)).toEqual([tipo]);
  });
  it('CNAME de terceiro não libera IP privado', async () => {
    const r = await classificarHost(h, { dns: dnsFalso({ a: { [h]: ['10.0.0.1'] }, cname: { [h]: ['a.outro.com'] } }), autorizados });
    expect(r.ips[0]!.tipo).toBe('privado');
  });
  it('não entra em laço de CNAME', async () => {
    const r = await classificarHost(h, { dns: dnsFalso({ cname: { [h]: ['b.exemplo.com.br'], 'b.exemplo.com.br': [h] } }), autorizados });
    expect(r.ips).toEqual([]);
  });
  it('avisa falha de DNS em vez de fingir que não há IP', async () => {
    await expect(classificarHost(h, { dns: dnsFalso({ a: { [h]: new Error('SERVFAIL') } }), autorizados })).rejects.toThrow('SERVFAIL');
  });
});
