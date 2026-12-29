import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { garantirAutorizacao } from '../src/autorizacao.js';
import { dominioRaiz, lerEntrada } from '../src/entrada.js';
import { ErroAutorizacao, ErroUso } from '../src/erros.js';

describe('lerEntrada', () => {
  it.each([
    ['exemplo.com.br', { host: 'exemplo.com.br', dominio: 'exemplo.com.br', alcance: 'dominio', caminhoBase: '/' }],
    ['https://www.exemplo.com.br/', { host: 'www.exemplo.com.br', dominio: 'exemplo.com.br', alcance: 'dominio' }],
    ['https://api.exemplo.com.br/v1?x=1#y', { host: 'api.exemplo.com.br', dominio: 'exemplo.com.br', alcance: 'host', caminhoBase: '/v1' }],
    ['HTTP://API.Exemplo.com.br:8443', { host: 'api.exemplo.com.br', porta: 8443 }],
    ['api.exemplo.com.br:8443/v1', { host: 'api.exemplo.com.br', porta: 8443, caminhoBase: '/v1' }],
    ['café.com.br', { host: 'xn--caf-dma.com.br', dominio: 'xn--caf-dma.com.br' }],
    ['exemplo.com.br.', { host: 'exemplo.com.br' }],
  ])('%s', (url, esperado) => expect(lerEntrada(url)).toMatchObject(esperado));

  it.each(['', 'ftp://exemplo.com', 'http://', 'localhost', 'com.br', '10.0.0.1', 'https://[::1]/', '-oX', 'a b.com', 'exemplo.com;ls'])(
    'recusa %j', (url) => expect(() => lerEntrada(url)).toThrow(ErroUso));

  it('trata plataforma compartilhada como domínio próprio de cada cliente', () => {
    expect(dominioRaiz('meuapp.vercel.app')).toBe('meuapp.vercel.app');
  });
});

describe('garantirAutorizacao', () => {
  const novo = () => join(mkdtempSync(join(tmpdir(), 'scan-')), 'sub', 'autorizados.json');

  it('pergunta uma vez, grava com 0600 e não repete', async () => {
    const arquivo = novo();
    const perguntar = vi.fn(async () => true);
    expect(await garantirAutorizacao({ dominio: 'a.com', arquivo, perguntar })).toEqual(['a.com']);
    expect(await garantirAutorizacao({ dominio: 'a.com', arquivo, perguntar })).toEqual(['a.com']);
    expect(perguntar).toHaveBeenCalledTimes(1);
    expect(statSync(arquivo).mode & 0o777).toBe(0o600);
  });
  it('recusa e não grava quando a resposta é não', async () => {
    const arquivo = novo();
    await expect(garantirAutorizacao({ dominio: 'a.com', arquivo, perguntar: async () => false })).rejects.toThrow(ErroAutorizacao);
    expect(() => readFileSync(arquivo)).toThrow();
  });
  it('sem terminal, exige --autorizo', async () => {
    const arquivo = novo();
    await expect(garantirAutorizacao({ dominio: 'a.com', arquivo })).rejects.toThrow(/--autorizo/);
    expect(await garantirAutorizacao({ dominio: 'a.com', arquivo, autorizo: true })).toEqual(['a.com']);
  });
  it('mantém os outros domínios e não sobrescreve arquivo corrompido', async () => {
    const arquivo = novo();
    await garantirAutorizacao({ dominio: 'a.com', arquivo, autorizo: true });
    expect(await garantirAutorizacao({ dominio: 'b.com', arquivo, autorizo: true })).toEqual(['a.com', 'b.com']);
    writeFileSync(arquivo, '{quebrado');
    await expect(garantirAutorizacao({ dominio: 'c.com', arquivo, autorizo: true })).rejects.toThrow(ErroUso);
    expect(readFileSync(arquivo, 'utf8')).toBe('{quebrado');
  });
});
