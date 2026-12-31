import { mkdtempSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { aceitar, aplicarAceitos, lerAceitos, revogar } from '../src/aceitos.js';
import { codigoSaida } from '../src/codigo.js';
import { Coletor } from '../src/coletor.js';
import { ErroUso } from '../src/erros.js';
import type { Achado } from '../src/tipos.js';

const novo = () => join(mkdtempSync(join(tmpdir(), 'scan-')), 'sub', 'aceitos.json');
const agora = new Date(2026, 11, 31, 12);
const achado = (p: Parameters<Coletor['falhou']>[1] = { evidencia: 'x' }): Achado => {
  const c = new Coletor({ ip: '8.8.4.4', porta: 5432 });
  c.falhou('banco-exposto', p);
  return c.achados[0]!;
};

describe('aceitar', () => {
  it('grava só para o usuário, com validade padrão de 90 dias', () => {
    const arquivo = novo();
    aceitar({ achado: achado(), motivo: ' Só a VPN chega aqui ', arquivo, agora });
    expect(lerAceitos(arquivo)).toMatchObject([{ id: achado().id, gravidade: 'alto', alvo: '8.8.4.4:5432', motivo: 'Só a VPN chega aqui', ate: '2027-03-31' }]);
    expect(statSync(arquivo).mode & 0o777).toBe(0o600);
  });
  it.each([
    ['sem motivo', { motivo: '  ' }], ['data passada', { ate: '2026-12-30' }], ['mais de um ano', { ate: '2028-01-01' }],
    ['data que não existe', { ate: '2027-02-30' }], ['formato errado', { ate: '31/12/2027' }],
  ])('recusa %s', (_n, p) => {
    const arquivo = novo();
    expect(() => aceitar({ achado: achado(), motivo: 'ok', arquivo, agora, ...p })).toThrow(ErroUso);
    expect(lerAceitos(arquivo)).toEqual([]);
  });
  it('revoga e informa quando não havia nada', () => {
    const arquivo = novo();
    aceitar({ achado: achado(), motivo: 'ok', arquivo, agora });
    expect(revogar(achado().id, arquivo)).toBe(true);
    expect(revogar(achado().id, arquivo)).toBe(false);
    expect(lerAceitos(arquivo)).toEqual([]);
  });
  it('arquivo corrompido é erro, e não lista vazia', () => {
    const arquivo = join(mkdtempSync(join(tmpdir(), 'scan-')), 'aceitos.json');
    writeFileSync(arquivo, '{quebrado');
    expect(() => lerAceitos(arquivo)).toThrow(ErroUso);
  });
});

describe('aplicarAceitos', () => {
  const com = (a: Achado, quando = agora, original = achado()) => {
    const arquivo = novo();
    aceitar({ achado: original, motivo: 'ok', ate: '2027-01-10', arquivo, agora });
    return aplicarAceitos([a], lerAceitos(arquivo), quando);
  };
  it('marca o achado sem mudar o original', () => {
    const a = achado();
    expect(com(a)).toEqual({ achados: [{ ...a, aceito: { motivo: 'ok', ate: '2027-01-10' } }], avisos: [] });
    expect(a).not.toHaveProperty('aceito');
  });
  it('vale até o fim do último dia e depois avisa', () => {
    expect(com(achado(), new Date(2027, 0, 10, 23, 59)).achados[0]).toHaveProperty('aceito');
    const r = com(achado(), new Date(2027, 0, 11));
    expect(r.achados[0]).not.toHaveProperty('aceito');
    expect(r.avisos.join()).toMatch(/venceu/);
  });
  it('perde o efeito se o achado ficar mais grave', () => {
    const r = com(achado({ evidencia: 'x', gravidade: 'critico' }));
    expect(r.achados[0]).not.toHaveProperty('aceito');
    expect(r.avisos.join()).toMatch(/mais grave/);
  });
  it('achado aceito não aciona o --fail-on', () => {
    const base = { completo: true, nota: { inconclusiva: false, hostsInconclusivos: 0 } } as unknown as Parameters<typeof codigoSaida>[0];
    expect(codigoSaida({ ...base, achados: [achado()] }, 'alto')).toBe(1);
    expect(codigoSaida({ ...base, achados: com(achado()).achados }, 'alto')).toBe(0);
  });
});
