import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

/** Só casos que terminam antes de qualquer acesso à rede. HOME isolado para não ler as autorizações reais. */
const cli = (...args: string[]) => new Promise<{ codigo: number; saida: string }>((ok) => {
  const casa = mkdtempSync(join(tmpdir(), 'scan-casa-'));
  execFile(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { env: { ...process.env, HOME: casa } }, (e, o, r) =>
    ok({ codigo: e ? Number(e.code) : 0, saida: o + r }));
});

describe('cli', () => {
  it('mostra a ajuda, com os serviços públicos consultados', async () => {
    const r = await cli('--help');
    expect(r.codigo).toBe(0);
    expect(r.saida).toMatch(/crt\.sh/);
    expect(r.saida).toMatch(/--fail-on/);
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
  it('doctor lista as ferramentas', async () => {
    const r = await cli('doctor');
    expect(r.saida).toMatch(/nmap/);
    expect(r.saida).toMatch(/nuclei/);
    expect(r.saida).toMatch(/subfinder/);
  });
});
