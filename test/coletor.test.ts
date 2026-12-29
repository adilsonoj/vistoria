import { describe, expect, it } from 'vitest';
import { Coletor, executarVerificacao, type Verificacao } from '../src/coletor.js';

const alvo = { host: 'a.com', porta: 443 };

describe('Coletor', () => {
  it('gera o mesmo id entre execuções, mesmo com evidência diferente', () => {
    const [a, b] = ['v1', 'v2'].map((evidencia) => {
      const c = new Coletor(alvo);
      c.falhou('git-exposto', { evidencia, local: '/.git/HEAD' });
      return c.achados[0]!.id;
    });
    expect(a).toBe(b);
  });
  it('gera ids diferentes por porta e por local', () => {
    const c = new Coletor(alvo);
    c.falhou('git-exposto', { evidencia: '', local: '/a' });
    c.falhou('git-exposto', { evidencia: '', local: '/b' });
    c.falhou('git-exposto', { evidencia: '', local: '/a', alvo: { host: 'a.com', porta: 8443 } });
    expect(new Set(c.achados.map((x) => x.id)).size).toBe(3);
  });
  it('mascara e corta a evidência', () => {
    const c = new Coletor(alvo);
    c.falhou('env-exposto', { evidencia: 'DB_PASSWORD=super-secreta-123\n' + 'x'.repeat(5000) });
    expect(c.achados[0]!.evidencia).not.toContain('super-secreta');
    expect(c.achados[0]!.evidencia.length).toBeLessThanOrEqual(2050);
  });
  it('mascara segredo que ficaria cortado no limite', () => {
    const c = new Coletor(alvo);
    c.falhou('segredo-em-js', { evidencia: ' '.repeat(2035) + 'sk_live_a1B2c3D4e5F6g7H8i9J0k1L2' });
    expect(c.achados[0]!.evidencia).not.toContain('sk_live_a1');
  });
});

describe('executarVerificacao', () => {
  const v = (p: Partial<Verificacao<object>>): Verificacao<object> => ({
    nome: 'x', regras: ['csp-ausente', 'nosniff-ausente'], aplicavel: () => true, executar: async () => {}, ...p,
  });
  it('marca como inconclusivas as regras que faltaram quando há erro', async () => {
    const c = await executarVerificacao(v({
      executar: async (_ctx, col) => { col.passou('csp-ausente'); throw new Error('conexão caiu'); },
    }), {}, alvo);
    expect(c.execucoes).toMatchObject([
      { regra: 'csp-ausente', status: 'passou' },
      { regra: 'nosniff-ausente', status: 'inconclusivo', motivo: 'conexão caiu' },
    ]);
  });
  it('não deixa regra sumir quando o módulo esquece de registrar', async () => {
    const c = await executarVerificacao(v({}), {}, alvo);
    expect(c.execucoes.map((e) => e.status)).toEqual(['inconclusivo', 'inconclusivo']);
  });
  it('marca não aplicável com o motivo', async () => {
    const c = await executarVerificacao(v({ aplicavel: () => 'Não é web' }), {}, alvo);
    expect(c.execucoes).toMatchObject([{ status: 'nao_aplicavel', motivo: 'Não é web' }, { status: 'nao_aplicavel' }]);
  });
});
