import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { Coletor } from '../src/coletor.js';
import { criarGravador } from '../src/relatorio/gravar.js';
import { gerarHtml } from '../src/relatorio/html.js';
import { resumoTerminal } from '../src/relatorio/terminal.js';
import { calcularNotaDominio, calcularNotaHost } from '../src/nota.js';
import type { Resultado } from '../src/varrer.js';

let r: Resultado;
beforeAll(() => {
  const col = new Coletor({ host: 'a.com', porta: 443 });
  col.falhou('versao-exposta', { evidencia: 'server: <script>alert(1)</script>\u001b[2J\u001b]0;x\u0007\u202e/1.0' });
  col.falhou('git-exposto', { evidencia: 'ref: refs/heads/main', local: '/.git/HEAD', titulo: '"><img src=x onerror=alert(1)>' });
  col.passou('csp-ausente');
  col.inconclusivo('dnssec-ausente', 'Sem resposta <b>do resolvedor</b>');
  const nota = calcularNotaHost(col.execucoes, col.achados);
  r = {
    esquema: 1, ferramenta: { versao: '0.1.0', regras: 1, nmap: '7.97', nuclei: null, templates: null },
    entrada: { host: 'a.com', dominio: 'a.com', alcance: 'dominio', caminhoBase: '/' }, inicio: '2026-12-29T12:00:00.000Z', fim: '2026-12-29T12:05:00.000Z',
    completo: true, rapido: false, avisos: ['Aviso <i>x</i>'], execucoes: col.execucoes, achados: col.achados,
    hosts: [{ host: 'a.com', tipo: 'web', ips: [{ ip: '8.8.4.4', tipo: 'direto' }], portas: [443], nota }],
    nota: calcularNotaDominio([{ host: 'a.com', nota }]),
  };
});

describe('HTML', () => {
  it('não deixa conteúdo do alvo virar código', () => {
    const h = gerarHtml(r);
    expect(h).not.toMatch(/<script|<img|<b>do|<i>x/i);
    expect(h).toContain('&lt;script&gt;');
    expect(h).not.toMatch(/[\u001b\u0007\u202e]/);
  });
  it('não carrega nada de fora', () => {
    const h = gerarHtml(r);
    expect(h).toContain("default-src 'none'");
    expect(h).not.toMatch(/(src|href)="(https?:)?\/\//);
    expect(h).not.toMatch(/url\(|@import/);
  });
  it('mostra o que não foi testado e os limites da nota', () => {
    const h = gerarHtml(r);
    expect(h).toContain('Não testado');
    expect(h).toContain('Sem resposta');
    expect(h).toMatch(/login/);
  });
});

describe('achado por IP', () => {
  it('mostra quais hosts usam o IP', () => {
    const col = new Coletor({ ip: '8.8.4.4', porta: 6379 });
    col.falhou('servico-sem-autenticacao', { evidencia: 'x' });
    const com = { ...r, achados: col.achados };
    expect(gerarHtml(com)).toMatch(/8\.8\.4\.4:6379 \(a\.com\)/);
    expect(resumoTerminal(com, false)).toMatch(/8\.8\.4\.4:6379 \(a\.com\)/);
  });
});

describe('terminal', () => {
  it('remove sequências de controle do alvo', () => {
    const t = resumoTerminal(r, false);
    expect(t).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e]/);
    expect(t).toContain('a.com');
    expect(t).toMatch(/Não testado/);
  });
});

describe('gravar', () => {
  it('cria os dois arquivos só para o usuário e sobrescreve o parcial', () => {
    const base = mkdtempSync(join(tmpdir(), 'scan-rel-'));
    const g = criarGravador(r.entrada.host, new Date(r.inicio), base);
    g.gravar({ ...r, completo: false });
    const { html, json } = g.gravar(r);
    for (const f of [html, json]) expect(statSync(f).mode & 0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(json, 'utf8')).completo).toBe(true);
    expect(html).toMatch(/relatorios\/a\.com\/2026-12-29/);
  });
});
