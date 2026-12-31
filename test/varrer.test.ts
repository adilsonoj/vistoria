import { describe, expect, it, vi } from 'vitest';
import { codigoSaida } from '../src/codigo.js';
import { lerEntrada } from '../src/entrada.js';
import type { RodarNmap } from '../src/portas.js';
import { varrer, type Opcoes } from '../src/varrer.js';
import type { Dns } from '../src/rede/dns.js';
import { ANTIGO, dnsFalso, paginas, servidor, servidorTcp, servidorTls, type Rota } from './ajuda.js';

const nmapCom = (portas: number[]): RodarNmap => async (a) => ({
  codigo: 0, erro: '', fim: 'normal',
  saida: a.includes('ssl-enum-ciphers') ? '' : `<nmaprun>${portas.map((p) => `<port protocol="tcp" portid="${p}"><state state="open"/></port>`).join('')}<finished exit="success"/></nmaprun>`,
});
const semNmap: RodarNmap = async () => ({ codigo: null, saida: '', erro: '', fim: 'ausente' });
const H = 'api.exemplo.com.br';

async function rodar(p: Partial<Opcoes> & { dns: Dns; url?: string }) {
  return varrer(lerEntrada(p.url ?? H), {
    rapido: true, autorizados: ['exemplo.com.br'], certificados: async () => [], subfinder: async () => null, nmap: nmapCom([]),
    nuclei: false, intervaloMs: 0, tempoSondaMs: 300, ...p,
  });
}
const lab = (http: number, portas: number[] = [http]) => ({ permitirPrivado: true, somentePortas: portas, portaHttps: 1, portaHttp: http });
const local = (h = H) => dnsFalso({ a: { [h]: ['127.0.0.1'] } });

describe('varrer', () => {
  it('varre um host do começo ao fim', async () => {
    const http = await servidor(paginas({ '/': '<html><body>oi</body></html>', '/.env': 'DB_PASSWORD=super-secreta-123' }));
    const redis = await servidorTcp((s) => s.on('data', (d) => { if (String(d).startsWith('PING')) s.write('+PONG\r\n'); else s.destroy(); }));
    const r = await rodar({ dns: local(), nmap: nmapCom([http, redis]), lab: lab(http, [http, redis]) });
    expect(r.completo).toBe(true);
    expect(r.hosts).toMatchObject([{ host: H, tipo: 'web', nota: { letra: 'F' } }]);
    expect(r.achados.map((a) => a.regra)).toEqual(expect.arrayContaining(['servico-sem-autenticacao', 'env-exposto', 'http-sem-redirecionamento', 'spf-ausente']));
    expect(JSON.stringify(r)).not.toContain('super-secreta');
  });

  describe('endereço só com HTTP', () => {
    const redirecionamento = async (rota: Rota) => {
      const http = await servidor(rota);
      const r = await rodar({ dns: local(), nmap: nmapCom([http]), lab: lab(http) });
      return { achado: r.achados.find((a) => a.regra === 'http-sem-redirecionamento'), nota: r.hosts[0]!.nota };
    };
    it('página sem HTTPS é achado alto e limita a nota a C', async () => {
      const { achado, nota } = await redirecionamento(paginas({ '/': '<html><body>oi</body></html>' }));
      expect(achado).toMatchObject({ gravidade: 'alto', confianca: 'alta', titulo: 'Site sem HTTPS' });
      expect(['A', 'B']).not.toContain(nota.letra);
    });
    it('pedido de login sem HTTPS também é alto', async () => {
      expect((await redirecionamento((_q, s) => { s.writeHead(401).end('login'); })).achado).toMatchObject({ gravidade: 'alto' });
    });
    it('página de erro sem conteúdo continua média', async () => {
      expect((await redirecionamento(paginas({}))).achado).toBeUndefined();
      expect((await redirecionamento((_q, s) => { s.writeHead(404).end('<h1>Not Found</h1>'); })).achado).toMatchObject({ gravidade: 'medio' });
    });
    it('quem redireciona para HTTPS não é acusado', async () => {
      expect((await redirecionamento((_q, s) => { s.writeHead(301, { location: `https://${H}/` }).end(); })).achado).toBeUndefined();
    });
    it('se a porta HTTPS está aberta e muda, a confiança é média', async () => {
      const muda = await servidorTcp(() => {});
      const http = await servidor(paginas({ '/': '<html></html>' }));
      const r = await rodar({ dns: local(), nmap: nmapCom([http, muda]), lab: { ...lab(http, [http, muda]), portaHttps: muda } });
      expect(r.achados.find((a) => a.regra === 'http-sem-redirecionamento')).toMatchObject({ gravidade: 'alto', confianca: 'media' });
    });
    it('porta HTTP extra de um site com HTTPS continua média', async () => {
      const extra = await servidor(paginas({ '/': '<html></html>' }));
      const https = await servidorTls((s) => s.once('data', () => s.end('HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n')));
      const r = await rodar({ url: `http://${H}:${extra}`, dns: local(), nmap: nmapCom([extra, https]), lab: { ...lab(1, [extra, https]), portaHttps: https } });
      expect(r.achados.filter((a) => a.regra === 'http-sem-redirecionamento')).toMatchObject([{ gravidade: 'medio', alvo: { porta: extra } }]);
    });
  });

  it('servidor que só aceita TLS 1.0 é identificado e testado', async () => {
    const https = await servidorTls((s) => s.once('data', () => s.end('HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 2\r\n\r\noi')), ANTIGO('TLSv1'));
    const r = await rodar({ dns: local(), nmap: nmapCom([https]), lab: { ...lab(1, [https]), portaHttps: https } });
    expect(r.hosts[0]!.tipo).toBe('web');
    expect(r.execucoes.find((e) => e.regra === 'hsts-ausente')!.status).toBe('falhou');
  });

  it('borda, terceiro e privado nunca chegam ao nmap', async () => {
    const nmap = vi.fn(semNmap);
    const r = await rodar({
      url: 'exemplo.com.br', nmap,
      certificados: async () => ['cdn', 'ajuda', 'interno'].map((n) => `${n}.exemplo.com.br`),
      dns: dnsFalso({
        a: { 'cdn.exemplo.com.br': ['104.16.0.1'], 'ajuda.exemplo.com.br': ['8.8.4.4'], 'interno.exemplo.com.br': ['10.0.0.1'] },
        cname: { 'ajuda.exemplo.com.br': ['x.helpdesk.com'] },
      }),
      lab: { ...lab(1, []), permitirPrivado: false, semHttp: true },
    });
    expect(nmap.mock.calls.filter(([a]) => a.includes('-sT'))).toEqual([]);
    expect(r.hosts.map((h) => h.ips[0]?.tipo)).toEqual([undefined, 'terceiro', 'borda', 'privado']);
  });

  it('sem nmap, a nota é inconclusiva', async () => {
    const http = await servidor(paginas({ '/': '<html></html>' }));
    const r = await rodar({ dns: local(), nmap: semNmap, lab: lab(http) });
    expect(r.hosts[0]!.nota).toMatchObject({ inconclusiva: true, letra: null });
    expect(r.execucoes.find((e) => e.regra === 'varredura-portas')).toMatchObject({ status: 'nao_executado' });
    expect(r.execucoes.find((e) => e.regra === 'banco-exposto')!.status).not.toBe('passou');
  });

  it('interrupção devolve resultado parcial, sem nada aprovado por engano', async () => {
    const ac = new AbortController();
    const http = await servidor(() => ac.abort());
    const r = await rodar({ dns: local(), nmap: nmapCom([http]), lab: lab(http), sinal: ac.signal });
    expect(r.completo).toBe(false);
    expect(r.nota.inconclusiva).toBe(true);
    expect(r.execucoes.filter((e) => e.categoria === 'vazamentos').every((e) => e.status === 'inconclusivo')).toBe(true);
  });

  it('falha de DNS do host é inconclusiva, não "sem serviço"', async () => {
    const r = await rodar({ dns: dnsFalso({ a: { [H]: new Error('SERVFAIL') } }) });
    expect(r.hosts[0]!.nota.inconclusiva).toBe(true);
    expect(r.execucoes.some((e) => e.motivo?.includes('SERVFAIL'))).toBe(true);
  });

  it('achado de um IP vale para todos os hosts dele', async () => {
    const redis = await servidorTcp((s) => s.on('data', (d) => { if (String(d).startsWith('PING')) s.write('+PONG\r\n'); else s.destroy(); }));
    const http = await servidor(paginas({ '/': '<html></html>' }));
    const r = await rodar({
      url: 'exemplo.com.br', certificados: async () => ['a.exemplo.com.br', 'b.exemplo.com.br'], nmap: nmapCom([redis]), lab: lab(http, [redis]),
      dns: dnsFalso({ a: { 'a.exemplo.com.br': ['127.0.0.1'], 'b.exemplo.com.br': ['127.0.0.1'] } }),
    });
    expect(r.achados.filter((a) => a.regra === 'servico-sem-autenticacao')).toHaveLength(1);
    expect(r.hosts.filter((h) => h.nota.letra === 'F').map((h) => h.host)).toEqual(['a.exemplo.com.br', 'b.exemplo.com.br']);
  });

  it('servidor que recusa tudo com 403 não recebe nota boa', async () => {
    const http = await servidor((_q, s) => { s.writeHead(403).end('Forbidden'); });
    const r = await rodar({ dns: local(), nmap: nmapCom([http]), lab: lab(http) });
    expect(r.hosts[0]!.nota.inconclusiva).toBe(true);
    expect(r.execucoes.find((e) => e.regra === 'env-exposto')).toMatchObject({ status: 'inconclusivo', motivo: expect.stringMatching(/recusou/) });
  });
  it('bloqueio com 403 no meio da varredura invalida os testes aprovados', async () => {
    let n = 0;
    const http = await servidor((_q, s) => { if (++n > 35) s.writeHead(403).end('x'); else s.writeHead(200, { 'content-type': 'text/html' }).end('<html></html>'); });
    const r = await rodar({ dns: local(), nmap: nmapCom([http]), lab: lab(http) });
    expect(r.execucoes.find((e) => e.regra === 'env-exposto')!.status).toBe('inconclusivo');
  });
  it('porta informada na URL é verificada além das portas padrão', async () => {
    const extra = await servidor(paginas({ '/': '<html></html>', '/.env': 'DB_PASSWORD=super-secreta-123' }));
    const http = await servidor(paginas({ '/': '<html></html>', '/.git/HEAD': 'ref: refs/heads/main' }));
    const r = await rodar({ url: `http://${H}:${extra}`, dns: local(), nmap: nmapCom([http, extra]), lab: lab(http, [http, extra]) });
    expect(r.achados.map((a) => a.regra)).toEqual(expect.arrayContaining(['env-exposto', 'git-exposto']));
    expect(r.achados.filter((a) => a.regra === 'env-exposto')).toHaveLength(1);
  });
  it('aplica os riscos aceitos no resultado', async () => {
    const http = await servidor(paginas({ '/': '<html></html>' }));
    const op = { dns: local(), nmap: nmapCom([http]), lab: lab(http) };
    const { id } = (await rodar(op)).achados.find((a) => a.regra === 'spf-ausente')!;
    const aceite = { id, regra: 'spf-ausente' as const, titulo: 'SPF', alvo: 'exemplo.com.br', gravidade: 'medio' as const, motivo: 'Não envia e-mail', em: '2026-01-01', ate: '2999-01-01' };
    const r = await rodar({ ...op, aceitos: [aceite, { ...aceite, id: 'outro', ate: '2020-01-01' }] });
    expect(r.achados.filter((a) => a.aceito).map((a) => a.regra)).toEqual(['spf-ausente']);
    expect(r.avisos.join()).not.toMatch(/venceu/);
  });
  it('grava parcial ao fim de cada host', async () => {
    const http = await servidor(paginas({ '/': '<html></html>' }));
    const parcial = vi.fn();
    await rodar({ dns: local(), lab: lab(http), aoParcial: parcial });
    expect(parcial).toHaveBeenCalled();
    expect(parcial.mock.calls[0]![0].completo).toBe(false);
  });
});

describe('codigoSaida', () => {
  const r = (gravidade: string, confianca = 'alta', inconclusiva = false, completo = true) =>
    ({ completo, achados: [{ gravidade, confianca }], nota: { inconclusiva, hostsInconclusivos: 0 } }) as unknown as Parameters<typeof codigoSaida>[0];
  it.each([
    [r('alto'), undefined, 0], [r('alto'), 'alto', 1], [r('critico'), 'alto', 1], [r('medio'), 'alto', 0],
    [r('alto', 'baixa'), 'alto', 0], [r('baixo', 'alta', true), 'alto', 4], [r('baixo', 'alta', false, false), 'alto', 4], [r('alto', 'alta', true), 'alto', 1],
  ] as const)('caso %#', (res, nivel, codigo) => expect(codigoSaida(res, nivel)).toBe(codigo));
});
