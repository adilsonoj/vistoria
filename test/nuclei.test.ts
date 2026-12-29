import { describe, expect, it } from 'vitest';
import { argumentosNuclei, converterNuclei } from '../src/verificacoes/nuclei.js';

const linha = (id: string, severity: string, extra = {}) => JSON.stringify({ 'template-id': id, 'matched-at': 'https://a.com/x', info: { name: id, severity, description: 'd', remediation: 'r' }, ...extra });

describe('nuclei', () => {
  it('exclui testes invasivos e interação externa', () => {
    const a = argumentosNuclei('https://a.com', '/t');
    expect(a).toEqual(expect.arrayContaining(['-ni', '-lna', '-duc', '-etags', 'intrusive,dos,fuzz,fuzzing,bruteforce,default-login', '-rl', '10', '-s', 'medium,high,critical']));
    expect(a.join(' ')).not.toMatch(/cves|default-logins/);
  });
  it('converte gravidade, com confiança média, e ignora linhas quebradas', () => {
    const r = converterNuclei([linha('algo-exposto', 'critical'), 'lixo', linha('outro', 'unknown')].join('\n'), []);
    expect(r).toMatchObject([{ local: 'algo-exposto', gravidade: 'critico', confianca: 'media' }, { local: 'outro', gravidade: 'info' }]);
  });
  it('não repete o que a própria CLI já achou', () => {
    expect(converterNuclei(linha('git-config', 'medium'), ['git-exposto'])).toEqual([]);
    expect(converterNuclei(linha('git-config', 'medium'), [])).toHaveLength(1);
    expect(converterNuclei(linha('codeigniter-env', 'high'), ['env-exposto'])).toEqual([]);
    expect(converterNuclei(linha('mysql-dump', 'medium'), ['backup-exposto'])).toEqual([]);
    expect(converterNuclei(linha('traefik-dashboard', 'low'), ['painel-sem-login'])).toEqual([]);
  });
});
