import { describe, expect, it } from 'vitest';
import { calcularNotaDominio, calcularNotaHost } from '../src/nota.js';
import type { Achado, Categoria, Execucao, Status } from '../src/tipos.js';
import type { RegraId } from '../src/regras.js';

const ex = (regra: RegraId, categoria: Categoria, status: Status = 'passou'): Execucao => ({
  regra, categoria, status, alvo: { host: 'a.com' },
});
const ac = (regra: RegraId, categoria: Categoria, p: Partial<Achado> = {}): Achado => ({
  id: regra + (p.local ?? ''), regra, categoria, alvo: { host: 'a.com' }, gravidade: 'medio', confianca: 'alta',
  titulo: '', impacto: '', correcao: '', evidencia: '', ...p,
});
const tudoOk: Execucao[] = [
  ex('varredura-portas', 'portas'), ex('git-exposto', 'vazamentos'), ex('tls-antigo', 'tls'),
  ex('csp-ausente', 'web'), ex('cors-permissivo', 'api'), ex('spf-ausente', 'dns'),
];

describe('nota do host', () => {
  it('dá 100 e A quando tudo passou', () => {
    expect(calcularNotaHost(tudoOk, [])).toMatchObject({ valor: 100, letra: 'A', cobertura: 1, inconclusiva: false });
  });
  it('limita a 59 (F) com um crítico', () => {
    const n = calcularNotaHost(tudoOk, [ac('env-exposto', 'dns', { gravidade: 'critico' })]);
    expect(n).toMatchObject({ valor: 59, letra: 'F' });
  });
  it('limita a 79 (C) com um alto', () => {
    const n = calcularNotaHost(tudoOk, [ac('certificado-invalido', 'dns', { gravidade: 'alto', confianca: 'media' })]);
    expect(n).toMatchObject({ valor: 79, letra: 'C' });
  });
  it('não desconta confiança baixa nem info', () => {
    const n = calcularNotaHost(tudoOk, [
      ac('servico-sem-autenticacao', 'portas', { gravidade: 'critico', confianca: 'baixa' }),
      ac('caa-ausente', 'dns', { gravidade: 'info' }),
    ]);
    expect(n.valor).toBe(100);
  });
  it('desconta a mesma regra uma vez só', () => {
    const n = calcularNotaHost(tudoOk, [ac('tls-antigo', 'tls', { local: '1' }), ac('tls-antigo', 'tls', { local: '2' })]);
    expect(n.categorias.tls.nota).toBe(85);
  });
  it('soma templates diferentes do Nuclei', () => {
    const n = calcularNotaHost(tudoOk, [ac('nuclei', 'vazamentos', { local: 'x' }), ac('nuclei', 'vazamentos', { local: 'y' })]);
    expect(n.categorias.vazamentos.nota).toBe(70);
  });
  it('redistribui o peso de categoria não aplicável', () => {
    const semApi = tudoOk.map((e) => (e.categoria === 'api' ? { ...e, status: 'nao_aplicavel' as const } : e));
    // Portas 30 de 85: 100 - 15 * 30/85
    const n = calcularNotaHost(semApi, [ac('acesso-administrativo-exposto', 'portas')]);
    expect(n.categorias.api).toMatchObject({ aplicavel: false, nota: null });
    expect(n.valor).toBe(95);
    expect(n.cobertura).toBe(1);
  });
  it('não dá 100 para categoria sem teste concluído', () => {
    const e = tudoOk.map((x) => (x.categoria === 'web' ? { ...x, status: 'inconclusivo' as const } : x));
    const n = calcularNotaHost(e, []);
    expect(n.categorias.web.nota).toBeNull();
    expect(n.cobertura).toBeCloseTo(0.85);
  });
  it('fica inconclusiva com cobertura abaixo de 70%', () => {
    const e = tudoOk.map((x) => (['web', 'vazamentos'].includes(x.categoria) ? { ...x, status: 'inconclusivo' as const } : x));
    expect(calcularNotaHost(e, [])).toMatchObject({ inconclusiva: true, letra: null, valor: null });
  });
  it('fica inconclusiva se a primeira etapa de portas não terminou', () => {
    const e = [...tudoOk, ...Array.from({ length: 9 }, () => ex('banco-exposto', 'portas')), ex('varredura-portas', 'portas', 'inconclusivo')];
    expect(calcularNotaHost(e, [])).toMatchObject({ inconclusiva: true, letra: null });
  });
  it('mostra F com crítico mesmo com cobertura baixa', () => {
    const e = tudoOk.map((x) => (x.categoria === 'dns' ? x : { ...x, status: 'inconclusivo' as const }));
    const n = calcularNotaHost(e, [ac('env-exposto', 'vazamentos', { gravidade: 'critico' })]);
    expect(n).toMatchObject({ letra: 'F', inconclusiva: false });
    expect(n.valor).toBeLessThanOrEqual(59);
  });
  it('mostra "no máximo C" com alto e cobertura baixa', () => {
    const e = tudoOk.map((x) => (x.categoria === 'dns' ? x : { ...x, status: 'inconclusivo' as const }));
    const n = calcularNotaHost(e, [ac('banco-exposto', 'portas', { gravidade: 'alto' })]);
    expect(n).toMatchObject({ letra: null, inconclusiva: true, maximo: 'C' });
  });
  it('fica inconclusiva quando só há DNS para avaliar', () => {
    const e = tudoOk.map((x) => (x.categoria === 'dns' ? x : { ...x, status: 'nao_aplicavel' as const }));
    expect(calcularNotaHost(e, []).inconclusiva).toBe(true);
  });
});

describe('nota do domínio', () => {
  const nota = (valor: number | null) => ({ ...calcularNotaHost(tudoOk, []), valor, inconclusiva: valor === null });
  it('usa o pior host e conta os inconclusivos', () => {
    const d = calcularNotaDominio([{ host: 'a', nota: nota(95) }, { host: 'b', nota: nota(72) }, { host: 'c', nota: nota(null) }]);
    expect(d).toEqual({ valor: 72, letra: 'C', inconclusiva: false, piorHost: 'b', hostsInconclusivos: 1 });
  });
  it('host sem serviço não conta como inconclusivo', () => {
    const vazio = calcularNotaHost([ex('spf-ausente', 'dns')], []);
    expect(vazio.semServico).toBe(true);
    expect(calcularNotaDominio([{ host: 'a', nota: nota(95) }, { host: 'vazio', nota: vazio }])).toMatchObject({ letra: 'A', hostsInconclusivos: 0 });
    expect(calcularNotaDominio([{ host: 'vazio', nota: vazio }])).toMatchObject({ inconclusiva: true });
  });
  it('é inconclusiva sem nenhum host com nota', () => {
    expect(calcularNotaDominio([{ host: 'c', nota: nota(null) }])).toMatchObject({ valor: null, letra: null, inconclusiva: true });
  });
});
