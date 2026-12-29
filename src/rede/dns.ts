import { Resolver } from 'node:dns/promises';
import { rodar } from './processo.js';

/** Lista vazia significa "não existe". Falha de consulta lança erro, para não virar "ausente". */
export interface Dns {
  a(host: string): Promise<string[]>;
  aaaa(host: string): Promise<string[]>;
  cname(host: string): Promise<string[]>;
  txt(host: string): Promise<string[]>;
  caa(host: string): Promise<string[]>;
  /** null quando não foi possível consultar. */
  temDs(dominio: string): Promise<boolean | null>;
  /** false somente quando o DNS afirma que o nome não existe (NXDOMAIN). */
  existe(host: string): Promise<boolean>;
}

export function criarDns(): Dns {
  const r = new Resolver({ timeout: 4000, tries: 3 });
  const ler = async <T>(host: string, f: () => Promise<T[]>): Promise<T[]> => {
    try {
      return await f();
    } catch (e) {
      const codigo = (e as NodeJS.ErrnoException).code;
      if (codigo === 'ENODATA' || codigo === 'ENOTFOUND') return [];
      throw new Error(`O DNS não respondeu para ${host} (${codigo ?? 'erro'}).`);
    }
  };
  return {
    a: (h) => ler(h, () => r.resolve4(h)),
    aaaa: (h) => ler(h, () => r.resolve6(h)),
    cname: async (h) => (await ler(h, () => r.resolveCname(h))).map((c) => c.toLowerCase().replace(/\.$/, '')),
    txt: async (h) => (await ler(h, () => r.resolveTxt(h))).map((p) => p.join('')),
    caa: async (h) => (await ler(h, () => r.resolveCaa(h))).map((c) => c.issue ?? c.issuewild ?? c.iodef ?? ''),
    async temDs(dominio) {
      const s = await rodar('dig', ['+short', '+time=4', '+tries=2', 'DS', dominio], { tempoMs: 15_000 });
      if (s.codigo !== 0) return null;
      return /^\d+ \d+ \d+ [0-9A-F ]+$/im.test(s.saida);
    },
    async existe(h) {
      try {
        await r.resolve4(h);
        return true;
      } catch (e) {
        const codigo = (e as NodeJS.ErrnoException).code;
        if (codigo === 'ENOTFOUND') return false;
        if (codigo === 'ENODATA') return true;
        throw new Error(`O DNS não respondeu para ${h} (${codigo ?? 'erro'}).`);
      }
    },
  };
}
