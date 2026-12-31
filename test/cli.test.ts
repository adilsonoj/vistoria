import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { Coletor } from '../src/coletor.js';
import { calcularNotaDominio, calcularNotaHost } from '../src/nota.js';
import { criarGravador } from '../src/relatorio/gravar.js';
import type { Resultado } from '../src/varrer.js';

/** Só casos que terminam antes de qualquer acesso à rede. HOME isolado para não ler as autorizações reais. */
const novaCasa = () => mkdtempSync(join(tmpdir(), 'scan-casa-'));
const cli = (...args: string[]) => cliEm(novaCasa(), ...args);
const cliEm = (casa: string, ...args: string[]) => new Promise<{ codigo: number; saida: string }>((ok) => {
  execFile(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { env: { ...process.env, HOME: casa } }, (e, o, r) =>
    ok({ codigo: e ? Number(e.code) : 0, saida: o + r }));
});

describe('cli', () => {
  it('mostra a ajuda, com os serviços públicos consultados', async () => {
    const r = await cli('--help');
    expect(r.codigo).toBe(0);
    expect(r.saida).toMatch(/crt\.sh/);
    expect(r.saida).toMatch(/--fail-on/);
    expect(r.saida).toMatch(/--saida <pasta>/);
    expect(r.saida).toMatch(/\.local\/share\/scan-cli\/relatorios/);
  });
  it.each([[[]], [['localhost']], [['--inexistente', 'a.com']], [['exemplo.com', '--fail-on', 'enorme']]])('erro de uso sai com 2: %j', async (args) => {
    expect((await cli(...args)).codigo).toBe(2);
  });
  it('sem terminal e sem autorização sai com 3', async () => {
    const r = await cli('exemplo.com.br');
    expect(r.codigo).toBe(3);
    expect(r.saida).toMatch(/--autorizo/);
    expect(r.saida).not.toMatch(/at .*\.ts:\d+/);
  });
  describe('com relatórios gravados', () => {
    const gravar = (base: string, dia: number, f: (c: Coletor) => void) => {
      const c = new Coletor({ host: 'exemplo.com.br', porta: 443 });
      f(c);
      const nota = calcularNotaHost(c.execucoes, c.achados);
      const r = {
        esquema: 1, ferramenta: { versao: '0.1.0', regras: 2, nmap: null, nuclei: null, templates: null }, inicio: `2026-12-${dia}T12:00:00.000Z`, fim: '', completo: true, rapido: false,
        entrada: { host: 'exemplo.com.br', dominio: 'exemplo.com.br', alcance: 'dominio', caminhoBase: '/' }, avisos: [], execucoes: c.execucoes, achados: c.achados,
        hosts: [{ host: 'exemplo.com.br', tipo: 'web', ips: [], portas: [], nota }], nota: calcularNotaDominio([{ host: 'exemplo.com.br', nota }]),
      } as Resultado;
      return { id: c.achados[0]?.id ?? '', json: criarGravador('exemplo.com.br', new Date(r.inicio), base).gravar(r).json };
    };
    const falha = (c: Coletor) => c.falhou('git-exposto', { evidencia: 'x', local: '/.git/HEAD' });
    const padrao = (casa: string) => join(casa, '.local', 'share', 'scan-cli', 'relatorios');

    it('aceita, lista e revoga um risco', async () => {
      const casa = novaCasa();
      const { id } = gravar(padrao(casa), 29, falha);
      expect((await cliEm(casa, 'aceitar', id)).codigo).toBe(2);
      expect((await cliEm(casa, 'aceitar', '0000000000000000', '--motivo', 'x')).saida).toMatch(/Nenhum relatório/);
      expect(await cliEm(casa, 'aceitar', id, '--motivo', 'Repositório público')).toMatchObject({ codigo: 0, saida: expect.stringMatching(/Pasta \.git/) });
      expect((await cliEm(casa, 'aceitos')).saida).toMatch(new RegExp(`${id}[\\s\\S]*Repositório público`));
      expect((await cliEm(casa, 'revogar', id)).codigo).toBe(0);
      expect((await cliEm(casa, 'revogar', id)).codigo).toBe(2);
    }, 20_000);
    it('compara os dois últimos relatórios de um endereço ou dois arquivos', async () => {
      const casa = novaCasa();
      const base = join(casa, 'outra');
      const a = gravar(base, 28, falha);
      expect((await cliEm(casa, 'comparar', 'exemplo.com.br', '--saida', base)).saida).toMatch(/dois relatórios/);
      gravar(base, 29, falha);
      const c = gravar(base, 30, (x) => x.passou('git-exposto'));
      expect(await cliEm(casa, 'comparar', 'https://exemplo.com.br', '--saida', base)).toMatchObject({ codigo: 0, saida: expect.stringMatching(/Corrigidos \(1\)/) });
      expect((await cliEm(casa, 'comparar', a.json, c.json)).saida).toMatch(/Corrigidos \(1\)/);
      expect((await cliEm(casa, 'comparar', a.json, join(casa, 'nada.json'))).codigo).toBe(2);
    }, 20_000);
  });
  it('doctor lista as ferramentas', async () => {
    const r = await cli('doctor');
    expect(r.saida).toMatch(/nmap/);
    expect(r.saida).toMatch(/nuclei/);
    expect(r.saida).toMatch(/subfinder/);
  });
});
