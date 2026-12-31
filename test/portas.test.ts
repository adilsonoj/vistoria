import { describe, expect, it } from 'vitest';
import { Coletor } from '../src/coletor.js';
import { mensagemMongo } from '../src/rede/sondas.js';
import { lerNmap, varrerPortas, verificarServicos, type RodarNmap } from '../src/portas.js';
import { paginas, servidor, servidorTcp } from './ajuda.js';

const xml = (portas: number[], fim = 'success', extra = '') => `<?xml version="1.0"?><nmaprun><host ${extra}><ports>
${portas.map((p) => `<port protocol="tcp" portid="${p}"><state state="open" reason="syn-ack"/><service name="x"/></port>`).join('\n')}
<port protocol="tcp" portid="9999"><state state="filtered"/></port></ports></host>
<runstats><finished time="1" exit="${fim}"/></runstats></nmaprun>`;

describe('lerNmap', () => {
  it('lista só as abertas', () => expect(lerNmap(xml([80, 443]))).toEqual({ abertas: [80, 443], completo: true }));
  it('XML cortado é incompleto', () => expect(lerNmap(xml([80]).slice(0, 220)).completo).toBe(false));
  it('host com tempo esgotado é incompleto', () => expect(lerNmap(xml([80], 'success', 'timedout="true"')).completo).toBe(false));
  it('erro do nmap é incompleto', () => expect(lerNmap(xml([], 'error')).completo).toBe(false));
});

describe('varrerPortas', () => {
  const normal = (r: Partial<Awaited<ReturnType<RodarNmap>>>) => ({ codigo: 0, saida: '', erro: '', fim: 'normal' as const, ...r });
  it('faz as duas etapas e junta as portas', async () => {
    const args: string[][] = [];
    const r = await varrerPortas('8.8.4.4', {
      rapido: false, rodarNmap: async (a) => { args.push(a); return normal({ saida: xml(args.length === 1 ? [80] : [12345]) }); }, comuns: [80, 443],
    });
    expect(r).toEqual({ abertas: [80, 12345], etapa1: 'passou', etapa2: 'passou' });
    expect(args[0]).toEqual(expect.arrayContaining(['-sT', '-Pn', '-n', '--max-rate', '500', '8.8.4.4']));
    expect(args[0]!.join(' ')).toContain('6379');
    expect(args[1]).toContain('--exclude-ports');
  });
  it('no modo rápido não roda a segunda etapa', async () => {
    const r = await varrerPortas('8.8.4.4', { rapido: true, rodarNmap: async () => normal({ saida: xml([80]) }), comuns: [80] });
    expect(r).toMatchObject({ etapa1: 'passou', etapa2: 'nao_executado' });
  });
  it('nmap ausente é nao_executado, não "sem portas abertas"', async () => {
    const r = await varrerPortas('8.8.4.4', { rapido: false, rodarNmap: async () => normal({ codigo: null, fim: 'ausente' }), comuns: [80] });
    expect(r).toMatchObject({ abertas: [], etapa1: 'nao_executado', etapa2: 'nao_executado' });
    expect(r.motivo).toMatch(/nmap/);
  });
  it('tempo esgotado guarda as portas já vistas e fica inconclusivo', async () => {
    const r = await varrerPortas('8.8.4.4', {
      rapido: false, rodarNmap: async () => normal({ codigo: null, fim: 'tempo', saida: xml([80]).slice(0, 220) }), comuns: [80],
    });
    expect(r).toMatchObject({ abertas: [80], etapa1: 'inconclusivo' });
  });
  it('usa -6 para IPv6', async () => {
    let a: string[] = [];
    await varrerPortas('2001:4860::1', { rapido: true, rodarNmap: async (x) => { a = x; return normal({ saida: xml([]) }); }, comuns: [80] });
    expect(a).toContain('-6');
  });
});

describe('verificarServicos', () => {
  const rodar = async (abertas: number[]) => {
    const col = new Coletor({ ip: '127.0.0.1' });
    const http = await verificarServicos({ ip: '127.0.0.1', nomes: [], abertas, tempoMs: 300 }, col);
    return { col, http };
  };
  it('acha Redis sem senha em porta trocada e separa as portas HTTP', async () => {
    const redis = await servidorTcp((s) => s.on('data', (d) => { if (String(d).startsWith('PING')) s.write('+PONG\r\n'); else s.destroy(); }));
    const web = await servidor(paginas({ '/': 'oi' }));
    const { col, http } = await rodar([redis, web]);
    expect(http).toEqual([{ porta: web, esquema: 'http' }]);
    expect(col.achados).toMatchObject([{ regra: 'servico-sem-autenticacao', gravidade: 'critico', titulo: 'Redis aceita comandos sem senha', alvo: { ip: '127.0.0.1', porta: redis } }]);
  });
  it('proxy que responde 404 em HTTP não esconde o banco publicado na mesma porta', async () => {
    const porta = await servidorTcp((s) => s.once('data', (d) => {
      if (String(d).startsWith('PING')) s.write('+PONG\r\n');
      else s.end('HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n');
    }));
    const { col, http } = await rodar([porta]);
    expect(http).toHaveLength(1);
    expect(col.achados).toMatchObject([{ regra: 'servico-sem-autenticacao' }]);
  });
  // O mongod responde 200 a um pedido HTTP feito na porta do banco.
  const AVISO_MONGO = 'It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n';
  const CABECALHO_MONGO = `HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ${AVISO_MONGO.length}\r\n\r\n`;
  const mongo = (lista: Buffer, partes: string[]) => servidorTcp((s) => {
    let comandos = 0;
    s.on('data', (d: Buffer) => {
      if (String(d).startsWith('GET ')) {
        s.write(partes[0]!);
        setTimeout(() => s.end(partes[1] ?? ''), 30);
      } else if (d.length > 16 && d.readUInt32LE(12) === 2013) s.write(comandos++ ? lista : mensagemMongo({ ok: 1, isWritablePrimary: true }));
      else s.destroy();
    });
  });
  it.each([
    ['sem senha', mensagemMongo({ ok: 1, databases: 'x' }), 'servico-sem-autenticacao', [CABECALHO_MONGO + AVISO_MONGO]],
    ['com senha', mensagemMongo({ ok: 0, codeName: 'Unauthorized' }), 'banco-exposto', [CABECALHO_MONGO + AVISO_MONGO]],
    ['com o aviso em outro pacote', mensagemMongo({ ok: 1, databases: 'x' }), 'servico-sem-autenticacao', [CABECALHO_MONGO, AVISO_MONGO]],
  ])('MongoDB que responde 200 em HTTP não é confundido com site: %s', async (_, lista, regra, partes) => {
    const porta = await mongo(lista, partes);
    const { col, http } = await rodar([porta]);
    expect(http).toEqual([]);
    expect(col.achados).toMatchObject([{ regra, alvo: { ip: '127.0.0.1', porta } }]);
  });
  it('site que só cita o aviso do MongoDB continua sendo tratado como site', async () => {
    const porta = await servidorTcp((s) => s.once('data', (d) => s.end(String(d).startsWith('GET ') ? CABECALHO_MONGO + AVISO_MONGO : '')));
    const { col, http } = await rodar([porta]);
    expect(http).toEqual([{ porta, esquema: 'http' }]);
    expect(col.achados).toEqual([]);
  });
  it('sem serviço exposto, registra que passou', async () => {
    const { col } = await rodar([]);
    expect(col.execucoes).toMatchObject([{ regra: 'banco-exposto', status: 'passou' }]);
  });
});
