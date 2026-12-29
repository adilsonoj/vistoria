import { describe, expect, it } from 'vitest';
import { buscarCertificados, descobrirHosts } from '../src/descoberta.js';
import { dnsFalso } from './ajuda.js';

const D = 'exemplo.com.br';
const base = { dominio: D, subfinder: async () => null };

describe('descobrirHosts', () => {
  it('junta fontes, remove duplicados, nomes de fora e nomes inválidos', async () => {
    const r = await descobrirHosts({
      ...base, dns: dnsFalso({ a: { [`api.${D}`]: ['8.8.4.4'], [`www.${D}`]: ['8.8.4.4'], [D]: ['8.8.4.4'] } }),
      certificados: async () => [`*.${D}`, `API.${D}`, 'outro.com', `mau${D}`, `a b.${D}`, `velho.${D}`],
    });
    expect(r.hosts).toEqual([D, `api.${D}`, `www.${D}`]);
  });
  it('mantém nome sem IP que ainda tem CNAME, para checar destino órfão', async () => {
    const r = await descobrirHosts({
      ...base, dns: dnsFalso({ cname: { [`promo.${D}`]: ['x.herokuapp.com'] } }), certificados: async () => [`promo.${D}`],
    });
    expect(r.hosts).toContain(`promo.${D}`);
  });
  it('não inventa hosts quando o DNS responde a qualquer nome', async () => {
    const dns = { ...dnsFalso(), a: async (h: string) => (h.endsWith(D) ? ['8.8.4.4'] : []) };
    const r = await descobrirHosts({ ...base, dns, certificados: async () => [`real.${D}`] });
    expect(r.hosts).toEqual([D, `real.${D}`, `www.${D}`]);
    expect(r.avisos.join()).toMatch(/qualquer nome/);
  });
  it('avisa quando uma fonte falha e segue com as outras', async () => {
    const r = await descobrirHosts({
      ...base, dns: dnsFalso({ a: { [`api.${D}`]: ['8.8.4.4'] } }), certificados: async () => { throw new Error('502'); },
    });
    expect(r.hosts).toContain(`api.${D}`);
    expect(r.avisos.join()).toMatch(/certificados/);
    expect(r.avisos.join()).toMatch(/subfinder/);
  });
});

describe('buscarCertificados', () => {
  it('usa a segunda fonte quando a primeira falha', async () => {
    const falso = (async (u: string) => u.includes('crt.sh')
      ? new Response('erro', { status: 502 })
      : Response.json([{ dns_names: [`a.${D}`, `b.${D}`] }])) as unknown as typeof fetch;
    const avisos: string[] = [];
    expect(await buscarCertificados(D, { buscar: falso, avisar: (t) => avisos.push(t) })).toEqual([`a.${D}`, `b.${D}`]);
    expect(avisos.join()).toMatch(/crt\.sh/);
  });
  it('lê vários nomes por certificado no crt.sh', async () => {
    const falso = (async () => Response.json([{ name_value: `a.${D}\nb.${D}` }])) as unknown as typeof fetch;
    expect(await buscarCertificados(D, { buscar: falso })).toEqual([`a.${D}`, `b.${D}`]);
  });
});
