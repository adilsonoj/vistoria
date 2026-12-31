import { describe, expect, it } from 'vitest';
import { Coletor } from '../src/coletor.js';
import { comparar } from '../src/comparar.js';
import { ErroUso } from '../src/erros.js';
import { textoComparacao } from '../src/relatorio/comparacao.js';
import type { Resultado } from '../src/varrer.js';

const IP = '8.8.4.4';
const alvo = { host: 'a.com', porta: 443 };
function resultado(f: (c: Coletor) => void, p: { portas?: number[]; regras?: number; host?: string; completo?: boolean } = {}): Resultado {
  const c = new Coletor(alvo);
  f(c);
  return {
    esquema: 1, ferramenta: { regras: p.regras ?? 2 }, entrada: { host: p.host ?? 'a.com' }, inicio: '2026-12-31T12:00:00.000Z', completo: p.completo ?? true,
    hosts: [{ host: 'a.com', ips: [{ ip: IP, tipo: 'direto' }], portas: p.portas ?? [443] }], execucoes: c.execucoes, achados: c.achados,
    nota: { valor: 79, letra: 'C', inconclusiva: false, hostsInconclusivos: 0 },
  } as unknown as Resultado;
}
const falha = (c: Coletor) => c.falhou('git-exposto', { evidencia: 'x', local: '/.git/HEAD' });
const grupo = (antes: Resultado, depois: Resultado) => {
  const c = comparar(antes, depois);
  return { novos: c.novos.length, pendentes: c.pendentes.length, corrigidos: c.corrigidos.length, naoVerificados: c.naoVerificados.length };
};
const NADA = { novos: 0, pendentes: 0, corrigidos: 0, naoVerificados: 0 };

describe('comparar', () => {
  it('separa novo, pendente e corrigido', () => {
    expect(grupo(resultado((c) => c.passou('git-exposto')), resultado(falha))).toEqual({ ...NADA, novos: 1 });
    expect(grupo(resultado(falha), resultado(falha))).toEqual({ ...NADA, pendentes: 1 });
    expect(grupo(resultado(falha), resultado((c) => c.passou('git-exposto')))).toEqual({ ...NADA, corrigidos: 1 });
  });
  it.each([
    ['inconclusivo', (c: Coletor) => c.inconclusivo('git-exposto', 'Tempo esgotado.')], ['ausente', () => {}],
    ['não aplicável', (c: Coletor) => c.naoAplicavel('git-exposto', 'Sem HTTP.')],
    ['parcial', (c: Coletor) => c.falhou('git-exposto', { evidencia: 'x', local: '/.git/config' })],
    ['aprovado em outro endereço', (c: Coletor) => c.passou('git-exposto', { host: 'b.com', porta: 443 })],
  ])('teste %s não conta como corrigido', (_n, f) => {
    expect(grupo(resultado(falha), resultado(f as (c: Coletor) => void))).toMatchObject({ corrigidos: 0, naoVerificados: 1 });
  });
  it('CNAME removido conta como corrigido', () => {
    const h = { host: 'a.com' };
    expect(grupo(resultado((c) => c.falhou('cname-orfao', { evidencia: 'x', alvo: h })), resultado((c) => c.naoAplicavel('cname-orfao', 'O host não usa CNAME.', h)))).toEqual({ ...NADA, corrigidos: 1 });
  });
  it('um teste do Nuclei que sumiu é corrigido, se o Nuclei terminou', () => {
    const n = (...ids: string[]) => (c: Coletor) => ids.forEach((local) => c.falhou('nuclei', { local, evidencia: 'x' }));
    expect(grupo(resultado(n('a', 'b')), resultado(n('b')))).toEqual({ ...NADA, corrigidos: 1, pendentes: 1 });
    expect(grupo(resultado(n('a', 'b')), resultado((c) => { n('b')(c); c.inconclusivo('nuclei', 'Tempo.'); }))).toMatchObject({ corrigidos: 0, naoVerificados: 1 });
  });

  describe('portas', () => {
    const banco = (c: Coletor) => c.falhou('banco-exposto', { evidencia: 'x', alvo: { ip: IP, porta: 5432 } });
    const portas = (completa: 'passou' | 'nao') => (c: Coletor) => {
      c.passou('varredura-portas', { ip: IP });
      if (completa === 'passou') c.passou('varredura-portas-completa', { ip: IP });
      else c.naoExecutado('varredura-portas-completa', 'Modo rápido.', { ip: IP });
    };
    it('porta fechada na varredura completa é corrigida', () => {
      expect(grupo(resultado(banco, { portas: [443, 5432] }), resultado(portas('passou')))).toEqual({ ...NADA, corrigidos: 1 });
    });
    it('no modo rápido, porta que não aparece não foi verificada', () => {
      expect(grupo(resultado(banco, { portas: [443, 5432] }), resultado(portas('nao')))).toMatchObject({ corrigidos: 0, naoVerificados: 1 });
    });
    it('sem varredura de portas, nada é corrigido', () => {
      expect(grupo(resultado(banco), resultado((c) => c.inconclusivo('varredura-portas', 'Tempo.', { ip: IP })))).toMatchObject({ corrigidos: 0, naoVerificados: 1 });
    });
    it('porta aberta que passou a exigir senha troca de achado', () => {
      const semSenha = (c: Coletor) => c.falhou('servico-sem-autenticacao', { evidencia: 'x', alvo: { ip: IP, porta: 5432 } });
      expect(grupo(resultado(semSenha), resultado((c) => { portas('nao')(c); banco(c); }, { portas: [5432] }))).toEqual({ ...NADA, novos: 1, corrigidos: 1 });
    });
    it('porta aberta sem resposta do banco só é corrigida se as sondas terminaram', () => {
      const depois = (f: (c: Coletor) => void) => resultado((c) => { portas('passou')(c); f(c); }, { portas: [5432] });
      expect(grupo(resultado(banco), depois((c) => c.passou('banco-exposto', { ip: IP })))).toEqual({ ...NADA, corrigidos: 1 });
      expect(grupo(resultado(banco), depois((c) => c.inconclusivo('banco-exposto', 'Tempo.', { ip: IP })))).toMatchObject({ corrigidos: 0, naoVerificados: 1 });
    });
  });

  it('avisa quando as regras mudaram ou uma varredura foi interrompida', () => {
    expect(comparar(resultado(falha, { regras: 1 }), resultado(falha, { completo: false })).avisos.join()).toMatch(/regras.*interrompida/is);
  });
  it('recusa endereços diferentes', () => {
    expect(() => comparar(resultado(falha), resultado(falha, { host: 'b.com' }))).toThrow(ErroUso);
  });
  it('o texto mostra os grupos e remove controles do alvo', () => {
    const t = textoComparacao(comparar(resultado((c) => c.falhou('git-exposto', { evidencia: 'x', titulo: 'Oi\u001b[2J' })), resultado((c) => c.passou('git-exposto'))));
    expect(t).toMatch(/Corrigidos \(1\)/);
    expect(t).toMatch(/Nenhum achado novo/);
    expect(t).not.toContain('\u001b');
  });
});
