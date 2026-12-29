import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { lerEntrada } from '../../src/entrada.js';
import { nmapReal } from '../../src/portas.js';
import type { Dns } from '../../src/rede/dns.js';
import { varrer, type Opcoes } from '../../src/varrer.js';

const ca = readFileSync('lab/certs/ca.crt', 'utf8');
const vazio = async () => [];
const dns: Dns = { a: async () => ['127.0.0.1'], aaaa: vazio, cname: vazio, txt: vazio, caa: vazio, temDs: async () => true, existe: async () => true };

const varrerLab = (host: string, lab: Opcoes['lab']) => varrer(lerEntrada(host), {
  rapido: true, autorizados: ['lab.test'], dns, certificados: vazio, subfinder: async () => null, nmap: nmapReal, intervaloMs: 0,
  nuclei: false, lab: { permitirPrivado: true, ca, ...lab },
});
const T = 180_000;

describe('laboratório', () => {
  it('acha todos os bancos expostos e respeita a allowlist do proxy', async () => {
    const r = await varrerLab('db.lab.test', { somentePortas: [16379, 16380, 15432, 15433, 15434, 17017, 17018], portaHttps: 1, portaHttp: 1 });
    const por = Object.fromEntries(r.achados.filter((a) => a.categoria === 'portas').map((a) => [a.alvo.porta, `${a.gravidade}: ${a.titulo}`]));
    expect(por).toEqual({
      16379: 'critico: Redis aceita comandos sem senha', 16380: 'alto: Redis acessível pela internet',
      15432: 'alto: Postgres acessível pela internet', 15433: 'alto: Postgres acessível pela internet',
      17017: 'critico: MongoDB aceita comandos sem senha', 17018: 'alto: MongoDB acessível pela internet',
    });
    expect(r.hosts[0]!.nota.letra).toBe('F');
  }, T);

  it('acha as falhas plantadas no site vulnerável', async () => {
    const r = await varrerLab('ruim.lab.test', { somentePortas: [18081, 18445], portaHttps: 18445, portaHttp: 18081 });
    const regras = new Set(r.achados.map((a) => a.regra));
    for (const x of ['env-exposto', 'git-exposto', 'backup-exposto', 'segredo-em-js', 'listagem-diretorio', 'cookie-inseguro', 'csp-ausente', 'hsts-ausente',
      'versao-exposta', 'certificado-invalido', 'tls-antigo', 'cifra-fraca', 'http-sem-redirecionamento']) expect(regras, x).toContain(x);
    expect(JSON.stringify(r)).not.toMatch(/senha-falsa-do-laboratorio|a1B2c3D4e5F6|valor-de-teste-123/);
  }, T);

  it('testa de verdade a API atrás do Traefik com 404 na raiz', async () => {
    const r = await varrerLab('semraiz.lab.test', { somentePortas: [18800, 18843], portaHttps: 18843, portaHttp: 18800 });
    expect(r.hosts[0]).toMatchObject({ tipo: 'api', nota: { letra: 'F' } });
    const regras = r.achados.map((a) => a.regra);
    expect(regras).toContain('env-exposto');
    expect(regras).not.toContain('http-sem-redirecionamento');
    expect(regras).not.toContain('certificado-invalido');
  }, T);

  it('acha painel do Traefik aberto em porta alternativa', async () => {
    const r = await varrerLab('painel.lab.test', { somentePortas: [18090], portaHttps: 1, portaHttp: 1 });
    expect(r.achados).toContainEqual(expect.objectContaining({ regra: 'painel-sem-login', titulo: 'Traefik: painel aberto sem login', alvo: { ip: '127.0.0.1', porta: 18090 } }));
  }, T);

  it.each([['limpo.lab.test', 18443], ['spa.lab.test', 18444]])('%s não gera achado médio ou maior', async (host, porta) => {
    const r = await varrerLab(host, { somentePortas: [porta, 18088], portaHttps: porta, portaHttp: 18088 });
    const graves = r.achados.filter((a) => !a.alvo.dominio && ['critico', 'alto', 'medio'].includes(a.gravidade));
    expect(graves).toEqual([]);
    expect(r.execucoes.filter((e) => e.status === 'inconclusivo')).toEqual([]);
    expect(r.hosts[0]!.tipo).toBe('web');
  }, T);
});
