import net, { isIP, type Socket } from 'node:net';
import tls from 'node:tls';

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
const MAX_NOMES = 15;

/** Verifica se o serviço responde. Somente leitura: nunca envia usuário, senha ou dados. */
export async function sondar(protocolo: Protocolo, op: OpcoesSonda): Promise<ResultadoSonda> {
  const conversar = CONVERSAS[protocolo];
  const direto = await comConexao(op, (s) => conversar(s, op));
  if (direto && direto.estado !== 'sem-resposta') return direto;
  if (protocolo === 'postgres' || protocolo === 'saudacao' || protocolo === 'rdp') return direto ?? SEM_RESPOSTA;
  // Proxies como o Traefik escolhem o destino pelo nome no TLS.
  for (const nome of op.nomes.slice(0, MAX_NOMES)) {
    const r = await comTls(op, nome, (s) => conversar(s, op));
    if (r && r.estado !== 'sem-resposta') return { ...r, via: nome };
  }
  return direto ?? SEM_RESPOSTA;
}

/**
 * Descobre se a porta fala HTTP. Testa com e sem TLS, porque proxies como o Traefik aceitam TLS em qualquer
 * porta e respondem 404, enquanto o serviço real está em HTTP. Já um servidor HTTPS responde 400 a HTTP puro.
 */
export async function detectarHttp(op: OpcoesSonda): Promise<{ esquema: 'http' | 'https'; status: number } | null> {
  const host = op.nomes[0] ?? op.ip;
  const pedido = `GET / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\nUser-Agent: scan-cli\r\n\r\n`;
  const status = async (s: Socket) => Number(/^HTTP\/\d(?:\.\d)? (\d{3})/.exec((await trocar(s, pedido, (b) => b.length >= 13, op)).toString('latin1'))?.[1] ?? 0);
  const comTlsStatus = (await comTls(op, isIP(host) ? undefined : host, status)) ?? 0;
  if (comTlsStatus && comTlsStatus < 400) return { esquema: 'https', status: comTlsStatus };
  const semTls = (await comConexao(op, status)) ?? 0;
  if (semTls && (!comTlsStatus || semTls !== 400)) return { esquema: 'http', status: semTls };
  return comTlsStatus ? { esquema: 'https', status: comTlsStatus } : null;
}

type Conversa = (s: Socket, op: OpcoesSonda) => Promise<ResultadoSonda>;

const CONVERSAS: Record<Protocolo, Conversa> = {
  async redis(s, op) {
    const r = (await trocar(s, 'PING\r\n', (b) => b.includes('\n'), op)).toString('latin1');
    if (r.startsWith('+PONG')) return { estado: 'sem-senha', detalhe: 'O Redis respondeu +PONG ao comando PING, sem login.' };
    if (/^-(NOAUTH|DENIED|NOPERM)/.test(r)) return { estado: 'exige-senha', detalhe: `O Redis respondeu: ${r.split('\r')[0]!.slice(0, 80)}` };
    return SEM_RESPOSTA;
  },

  async postgres(s, op) {
    const r = (await trocar(s, Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]), (b) => b.length >= 1, op)).toString('latin1');
    if (r === 'N') return erroPostgres(await trocar(s, VERSAO_INVALIDA, (b) => b.length >= 9, op), 'sem TLS');
    if (r !== 'S') return SEM_RESPOSTA;
    // Um proxy pode responder "S" sozinho. Só conta se o banco responder depois do TLS.
    const primeiro = await subirTls(s, op.nomes[0], op, async (t) => erroPostgres(await trocar(t, VERSAO_INVALIDA, (b) => b.length >= 9, op), 'com TLS'));
    if (primeiro && primeiro.estado !== 'sem-resposta') return primeiro;
    for (const nome of op.nomes.slice(1, MAX_NOMES)) {
      const x = await comConexao(op, async (novo) => {
        const y = await trocar(novo, Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]), (b) => b.length >= 1, op);
        if (y.toString('latin1') !== 'S') return SEM_RESPOSTA;
        return subirTls(novo, nome, op, async (t) => erroPostgres(await trocar(t, VERSAO_INVALIDA, (b) => b.length >= 9, op), 'com TLS'));
      });
      if (x && x.estado !== 'sem-resposta') return { ...x, via: nome };
    }
    return SEM_RESPOSTA;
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
  usar(tls.connect({ host: op.ip, port: op.porta, rejectUnauthorized: false, ...(nome && { servername: nome }) }), 'secureConnect', op, f);
const subirTls = <T>(s: Socket, nome: string | undefined, op: OpcoesSonda, f: (s: Socket) => Promise<T>) =>
  usar(tls.connect({ socket: s, rejectUnauthorized: false, ...(nome && { servername: nome }) }), 'secureConnect', op, f);
