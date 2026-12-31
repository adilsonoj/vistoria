import net, { isIP, type Socket } from 'node:net';
import tls from 'node:tls';
import { emParalelo } from '../util.js';
import { TLS_PERMISSIVO } from './tls.js';

export type Protocolo = 'redis' | 'postgres' | 'mongodb' | 'mysql' | 'amqp' | 'memcached' | 'saudacao' | 'rdp';

export interface ResultadoSonda {
  /** `exige-senha`: o serviço respondeu, mas não aceitou comandos sem login. */
  estado: 'sem-senha' | 'exige-senha' | 'sem-resposta';
  detalhe: string;
  /** Nome usado no TLS, quando o serviço só respondeu por ele. */
  via?: string;
}

export interface OpcoesSonda {
  ip: string;
  porta: number;
  /** Hosts que apontam para o IP, usados como SNI. */
  nomes: string[];
  tempoMs?: number;
  sinal?: AbortSignal;
}

const SEM_RESPOSTA: ResultadoSonda = { estado: 'sem-resposta', detalhe: 'A porta aceitou a conexão, mas o serviço não respondeu.' };
/** Respostas que não dependem do nome usado no TLS. */
const SO_DIRETO: Protocolo[] = ['saudacao', 'rdp'];

/**
 * Verifica se o serviço responde e devolve uma entrada por serviço encontrado. Somente leitura: nunca envia
 * usuário, senha ou dados. Proxies como o Traefik escolhem o destino pelo nome no TLS, então testa todos os nomes.
 */
export async function sondar(protocolo: Protocolo, op: OpcoesSonda): Promise<ResultadoSonda[]> {
  const conversar = CONVERSAS[protocolo];
  const direto = await comConexao(op, (s) => conversar(s, op));
  if (direto && direto.estado !== 'sem-resposta') return [direto];
  if (SO_DIRETO.includes(protocolo) || !op.nomes.length) return [];
  const postgres = protocolo === 'postgres';
  if (!postgres && !(await falaTls(op))) return [];
  const r = await emParalelo(op.nomes, 5, async (nome) => {
    const x = postgres ? await comConexao(op, (s) => conversar(s, op, nome)) : await comTls(op, nome, (s) => conversar(s, op));
    return x && { ...x, via: nome };
  });
  return r.filter((x) => x !== null && x.estado !== 'sem-resposta') as ResultadoSonda[];
}

/** false quando a porta claramente não usa TLS, para não repetir o teste com cada nome. */
export async function falaTls(op: OpcoesSonda): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.connect({ host: op.ip, port: op.porta });
    const fim = (v: boolean) => { clearTimeout(t); op.sinal?.removeEventListener('abort', parar); s.destroy(); resolve(v); };
    const parar = () => fim(false);
    const t = setTimeout(parar, tempo(op));
    op.sinal?.addEventListener('abort', parar, { once: true });
    s.on('error', parar).on('close', parar);
    const c = tls.connect({ socket: s, ...TLS_PERMISSIVO, ...(op.nomes[0] && { servername: op.nomes[0] }) });
    c.on('secureConnect', () => fim(true));
    // Alerta de TLS é resposta de quem fala TLS e recusou o nome; os demais erros, não.
    c.on('error', (e: NodeJS.ErrnoException) => fim(/ALERT/i.test(e.code ?? '')));
  });
}

export interface HttpDetectado {
  esquema: 'http' | 'https';
  status: number;
  /** A resposta é o aviso que o MongoDB dá, com status 200, a quem fala HTTP na porta do banco. */
  avisoMongo?: true;
}

const AVISO_MONGO = 'access MongoDB over HTTP on the native driver port';
/** O aviso vem em HTTP/1.0 e pode chegar depois do cabeçalho; nos outros casos, basta a linha de status. */
const leuHttp = (b: Buffer) => b.length >= 13 && (!b.toString('latin1', 0, 12).startsWith('HTTP/1.0 200') || b.length >= 512 || b.includes(AVISO_MONGO));

/**
 * Descobre se a porta fala HTTP. Testa com e sem TLS, porque proxies como o Traefik aceitam TLS em qualquer
 * porta e respondem 404, enquanto o serviço real está em HTTP. `preferir` decide nas portas 443 e 80.
 */
export async function detectarHttp(op: OpcoesSonda & { preferir?: 'http' | 'https' }): Promise<HttpDetectado | null> {
  const host = op.nomes[0] ?? op.ip;
  const pedido = `GET / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\nUser-Agent: scan-cli\r\n\r\n`;
  const ler = (esquema: HttpDetectado['esquema']) => async (s: Socket): Promise<HttpDetectado | null> => {
    const b = await trocar(s, pedido, leuHttp, op);
    const status = Number(/^HTTP\/\d(?:\.\d)? (\d{3})/.exec(b.toString('latin1', 0, 20))?.[1] ?? 0);
    return status ? { esquema, status, ...(b.includes(AVISO_MONGO) && { avisoMongo: true as const }) } : null;
  };
  const seguro = await comTls(op, isIP(host) ? undefined : host, ler('https'));
  if (seguro && (op.preferir === 'https' || (op.preferir !== 'http' && seguro.status !== 404))) return seguro;
  const puro = await comConexao(op, ler('http'));
  if (!seguro || !puro) return seguro ?? puro;
  // 400 é a resposta comum de um servidor HTTPS a HTTP puro.
  if (puro.status === 400) return seguro;
  return op.preferir === 'http' || puro.status !== 404 ? puro : seguro;
}

type Conversa = (s: Socket, op: OpcoesSonda, nome?: string) => Promise<ResultadoSonda>;

const CONVERSAS: Record<Protocolo, Conversa> = {
  async redis(s, op) {
    const r = (await trocar(s, 'PING\r\n', (b) => b.includes('\n'), op)).toString('latin1');
    if (r.startsWith('+PONG')) return { estado: 'sem-senha', detalhe: 'O Redis respondeu +PONG ao comando PING, sem login.' };
    if (/^-(NOAUTH|DENIED|NOPERM)/.test(r)) return { estado: 'exige-senha', detalhe: `O Redis respondeu: ${r.split('\r')[0]!.slice(0, 80)}` };
    return SEM_RESPOSTA;
  },

  async postgres(s, op, nome) {
    const r = (await trocar(s, PEDIDO_TLS_PG, (b) => b.length >= 1, op)).toString('latin1');
    if (r === 'N') return erroPostgres(await trocar(s, VERSAO_INVALIDA, (b) => b.length >= 9, op), 'sem TLS');
    if (r !== 'S') return SEM_RESPOSTA;
    // Um proxy pode responder "S" sozinho. Só conta se o banco responder depois do TLS.
    return (await subirTls(s, nome, op, async (t) => erroPostgres(await trocar(t, VERSAO_INVALIDA, (b) => b.length >= 9, op), 'com TLS'))) ?? SEM_RESPOSTA;
  },

  async mongodb(s, op) {
    const inteiro = (b: Buffer) => b.length >= 4 && b.length >= Math.min(b.readUInt32LE(0), 1_000_000);
    const ola = (await trocar(s, mensagemMongo({ hello: 1, $db: 'admin' }), inteiro, op)).toString('latin1');
    if (!/isWritablePrimary|maxWireVersion/.test(ola)) return SEM_RESPOSTA;
    const lista = (await trocar(s, mensagemMongo({ listDatabases: 1, nameOnly: true, $db: 'admin' }), inteiro, op)).toString('latin1');
    // Os nomes dos bancos não são guardados.
    if (/databases\0/.test(lista) && !/Unauthorized/.test(lista)) return { estado: 'sem-senha', detalhe: 'O MongoDB listou os bancos sem login.' };
    return { estado: 'exige-senha', detalhe: 'O MongoDB respondeu ao comando hello, mas exigiu login para listar os bancos.' };
  },

  async mysql(s, op) {
    const b = await trocar(s, null, (x) => x.length >= 6, op);
    if (b.length < 6 || b[3] !== 0 || (b[4] !== 10 && b[4] !== 9)) return SEM_RESPOSTA;
    const versao = b.subarray(5, b.indexOf(0, 5) === -1 ? 40 : b.indexOf(0, 5)).toString('latin1');
    return { estado: 'exige-senha', detalhe: `O MySQL se apresentou como versão ${versao}.` };
  },

  async amqp(s, op) {
    const b = await trocar(s, Buffer.from('AMQP\0\0\x09\x01', 'latin1'), (x) => x.length >= 11, op);
    // Quadro de método, canal 0, Connection.Start (10, 10).
    if (b.length >= 11 && b[0] === 1 && b.readUInt16BE(1) === 0 && b.readUInt32BE(7) === 0x000a000a) {
      return { estado: 'exige-senha', detalhe: 'O serviço de filas AMQP iniciou a conversa e aguardou o login.' };
    }
    return SEM_RESPOSTA;
  },

  async memcached(s, op) {
    const r = (await trocar(s, 'version\r\n', (b) => b.includes('\n'), op)).toString('latin1');
    return /^VERSION \S/.test(r) ? { estado: 'sem-senha', detalhe: `O Memcached respondeu ${r.trim().slice(0, 40)}, sem login.` } : SEM_RESPOSTA;
  },

  async saudacao(s, op) {
    const b = await trocar(s, null, (x) => x.length >= 3, op);
    const r = b.toString('latin1');
    if (/^(220[ -]|RFB )/.test(r) || b[0] === 0xff) {
      return { estado: 'exige-senha', detalhe: `O serviço se apresentou: ${r.replace(/[^\x20-\x7e]+/g, ' ').trim().slice(0, 80) || 'negociação Telnet'}` };
    }
    return SEM_RESPOSTA;
  },

  async rdp(s, op) {
    const b = await trocar(s, Buffer.from('030000130ee000000000000100080003000000', 'hex'), (x) => x.length >= 7, op);
    return b[0] === 3 && b[1] === 0 && b[5] === 0xd0 ? { estado: 'exige-senha', detalhe: 'O serviço de área de trabalho remota respondeu.' } : SEM_RESPOSTA;
  },
};

const PEDIDO_TLS_PG = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);
/** Início de sessão com versão 9.0, que não existe: o Postgres responde com erro antes de pedir usuário. */
const VERSAO_INVALIDA = Buffer.from([0, 0, 0, 9, 0, 9, 0, 0, 0]);

function erroPostgres(b: Buffer, modo: string): ResultadoSonda {
  return b[0] === 0x45 && b.includes('FATAL')
    ? { estado: 'exige-senha', detalhe: `O Postgres respondeu ao início da conversa (${modo}).` }
    : SEM_RESPOSTA;
}

export function mensagemMongo(doc: Record<string, number | boolean | string>): Buffer {
  const campos = Object.entries(doc).map(([k, v]) => {
    const nome = Buffer.from(`${k}\0`);
    if (typeof v === 'boolean') return Buffer.concat([Buffer.from([8]), nome, Buffer.from([v ? 1 : 0])]);
    if (typeof v === 'number') { const n = Buffer.alloc(4); n.writeInt32LE(v); return Buffer.concat([Buffer.from([16]), nome, n]); }
    const t = Buffer.from(`${v}\0`);
    const n = Buffer.alloc(4);
    n.writeInt32LE(t.length);
    return Buffer.concat([Buffer.from([2]), nome, n, t]);
  });
  const miolo = Buffer.concat(campos);
  const bson = Buffer.alloc(miolo.length + 5);
  bson.writeInt32LE(bson.length);
  miolo.copy(bson, 4);
  const cabeca = Buffer.alloc(21);
  cabeca.writeInt32LE(21 + bson.length, 0);
  cabeca.writeInt32LE(1, 4);
  cabeca.writeInt32LE(2013, 12); // OP_MSG
  return Buffer.concat([cabeca, bson]);
}

const tempo = (op: OpcoesSonda) => op.tempoMs ?? 5000;

/** Envia e acumula a resposta até `pronto`, fechar ou esgotar o tempo. */
function trocar(s: Socket, dados: Buffer | string | null, pronto: (b: Buffer) => boolean, op: OpcoesSonda): Promise<Buffer> {
  return new Promise((resolve) => {
    let acumulado = Buffer.alloc(0);
    const terminar = () => {
      clearTimeout(t);
      s.off('data', aoReceber).off('close', terminar).off('end', terminar);
      s.pause();
      resolve(acumulado);
    };
    const aoReceber = (d: Buffer) => { acumulado = Buffer.concat([acumulado, d]); if (acumulado.length > 1_000_000 || pronto(acumulado)) terminar(); };
    const t = setTimeout(terminar, tempo(op));
    if (s.destroyed || s.readableEnded) { terminar(); return; }
    s.on('data', aoReceber).on('close', terminar).on('end', terminar);
    s.resume();
    if (dados !== null) s.write(dados);
  });
}

async function usar<T>(s: Socket, evento: 'connect' | 'secureConnect', op: OpcoesSonda, f: (s: Socket) => Promise<T>): Promise<T | null> {
  const aoInterromper = () => s.destroy();
  op.sinal?.addEventListener('abort', aoInterromper, { once: true });
  try {
    const abriu = await new Promise<boolean>((ok) => {
      const t = setTimeout(() => ok(false), tempo(op));
      const fim = (v: boolean) => { clearTimeout(t); ok(v); };
      s.once(evento, () => fim(true)).once('close', () => fim(false));
      s.on('error', () => fim(false));
      if (op.sinal?.aborted) fim(false);
    });
    return abriu ? await f(s) : null;
  } finally {
    op.sinal?.removeEventListener('abort', aoInterromper);
    s.destroy();
  }
}

const comConexao = <T>(op: OpcoesSonda, f: (s: Socket) => Promise<T>) => usar(net.connect({ host: op.ip, port: op.porta }), 'connect', op, f);
const comTls = <T>(op: OpcoesSonda, nome: string | undefined, f: (s: Socket) => Promise<T>) =>
  usar(tls.connect({ host: op.ip, port: op.porta, ...TLS_PERMISSIVO, ...(nome && { servername: nome }) }), 'secureConnect', op, f);
const subirTls = <T>(s: Socket, nome: string | undefined, op: OpcoesSonda, f: (s: Socket) => Promise<T>) =>
  usar(tls.connect({ socket: s, ...TLS_PERMISSIVO, ...(nome && { servername: nome }) }), 'secureConnect', op, f);
