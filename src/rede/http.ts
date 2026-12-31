import http, { type IncomingHttpHeaders } from 'node:http';
import https from 'node:https';
import { isIPv6, type LookupFunction } from 'node:net';
import { setTimeout as esperar } from 'node:timers/promises';
import { brotliDecompressSync, constants, gunzipSync, inflateSync } from 'node:zlib';
import { VERSAO } from '../versao.js';
import { TLS_PERMISSIVO } from './tls.js';

export class ErroBloqueio extends Error {}

export interface Resposta {
  url: string;
  status: number;
  headers: IncomingHttpHeaders;
  corpo: string;
  bruto: Buffer;
  truncado: boolean;
}

export interface OpcoesPedido {
  metodo?: 'GET' | 'HEAD' | 'POST' | 'OPTIONS';
  headers?: Record<string, string>;
  corpo?: string;
  /** Segue redirecionamentos dentro do escopo autorizado. */
  seguir?: boolean;
  limite?: number;
}

export interface OpcoesCliente {
  /** Devolve um IP já validado pelo escopo ou lança erro. */
  resolver: (host: string) => Promise<string>;
  autorizado: (host: string) => boolean;
  sinal?: AbortSignal;
  tempoMs?: number;
  intervaloMs?: number;
}

const LIMITE_CORPO = 5 * 1024 * 1024;
const MAX_SIMULTANEAS = 5;
const MAX_BLOQUEIOS = 5;
const MAX_REDIRECIONAMENTOS = 5;

interface EstadoHost { proxima: number; ativas: number; fila: (() => void)[]; bloqueios: number }

/** Único caminho para HTTP: fixa o IP validado, limita o ritmo e para quando é bloqueado. */
export class ClienteHttp {
  private hosts = new Map<string, EstadoHost>();

  constructor(private readonly op: OpcoesCliente) {}

  async pedir(url: string, op: OpcoesPedido = {}): Promise<Resposta> {
    let atual = new URL(url);
    for (let i = 0; ; i++) {
      const r = await this.umPedido(atual, op);
      const destino = destinoDe(r, atual);
      if (!op.seguir || !destino || i >= MAX_REDIRECIONAMENTOS || !this.op.autorizado(destino.hostname)) return r;
      atual = destino;
    }
  }

  /** Mesmo cliente e mesmos limites, com um host preso a outro IP dele. */
  fixadoEm(host: string, ip: string): ClienteHttp {
    const c = new ClienteHttp({ ...this.op, resolver: async (h) => (h === host ? ip : this.op.resolver(h)) });
    c.hosts = this.hosts;
    return c;
  }

  private async umPedido(url: URL, op: OpcoesPedido): Promise<Resposta> {
    if (!this.op.autorizado(url.hostname)) throw new Error(`${url.hostname} está fora do escopo autorizado.`);
    const ip = await this.op.resolver(url.hostname);
    const estado = this.estado(url.hostname);
    await this.entrar(estado);
    try {
      if (estado.bloqueios >= MAX_BLOQUEIOS) throw new ErroBloqueio('O servidor bloqueou ou recusou as requisições seguidas.');
      const r = await this.enviar(url, ip, op);
      const bloqueou = r.status === 429 || r.status === 503 || r.headers['cf-mitigated'] !== undefined;
      estado.bloqueios = bloqueou ? estado.bloqueios + 1 : 0;
      return r;
    } catch (e) {
      if (!(e instanceof ErroBloqueio)) estado.bloqueios++;
      throw e;
    } finally {
      estado.ativas--;
      estado.fila.shift()?.();
    }
  }

  private estado(host: string): EstadoHost {
    let e = this.hosts.get(host);
    if (!e) this.hosts.set(host, (e = { proxima: 0, ativas: 0, fila: [], bloqueios: 0 }));
    return e;
  }

  private async entrar(e: EstadoHost): Promise<void> {
    while (e.ativas >= MAX_SIMULTANEAS) await new Promise<void>((ok) => e.fila.push(ok));
    e.ativas++;
    const agora = Date.now();
    const vez = Math.max(agora, e.proxima);
    e.proxima = vez + (this.op.intervaloMs ?? 100);
    if (vez > agora) await esperar(vez - agora);
  }

  private enviar(url: URL, ip: string, op: OpcoesPedido): Promise<Resposta> {
    const limite = op.limite ?? LIMITE_CORPO;
    const sinal = this.op.sinal;
    return new Promise((resolve, reject) => {
      if (sinal?.aborted) { reject(new Error('Varredura interrompida.')); return; }
      const familia = isIPv6(ip) ? 6 : 4;
      const lookup: LookupFunction = (_h, o, cb) => {
        if (o.all) (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: ip, family: familia }]);
        else cb(null, ip, familia);
      };
      const comum = {
        method: op.metodo ?? 'GET', lookup, agent: false as const,
        headers: {
          'user-agent': `scan-cli/${VERSAO}`, accept: '*/*', 'accept-encoding': 'identity',
          ...(op.corpo !== undefined && { 'content-length': String(Buffer.byteLength(op.corpo)) }),
          ...op.headers,
        },
      };
      const req = url.protocol === 'https:'
        // O certificado é avaliado à parte; aqui interessa o conteúdo, mesmo com certificado inválido.
        ? https.request(url, { ...comum, ...TLS_PERMISSIVO, servername: url.hostname })
        : http.request(url, comum);

      const terminar = (acao: () => void) => {
        clearTimeout(relogio);
        sinal?.removeEventListener('abort', aoInterromper);
        acao();
        req.destroy();
      };
      const falhar = (e: Error) => terminar(() => reject(e));
      const aoInterromper = () => falhar(new Error('Varredura interrompida.'));
      const relogio = setTimeout(() => falhar(new Error('Tempo esgotado sem resposta completa.')), this.op.tempoMs ?? 10_000);
      sinal?.addEventListener('abort', aoInterromper, { once: true });
      req.on('error', falhar);
      req.on('response', (res) => {
        const partes: Buffer[] = [];
        let total = 0;
        const concluir = (truncado: boolean) => terminar(() => {
          const c = descompactar(Buffer.concat(partes).subarray(0, limite), res.headers['content-encoding'], limite);
          resolve({
            url: url.href, status: res.statusCode ?? 0, headers: res.headers,
            corpo: c.dados.toString('utf8'), bruto: c.dados, truncado: truncado || c.truncado,
          });
        });
        res.on('data', (d: Buffer) => { partes.push(d); total += d.length; if (total > limite) concluir(true); });
        res.on('end', () => concluir(false));
        res.on('error', falhar);
      });
      req.end(op.corpo);
    });
  }
}

/** Destino do redirecionamento, se houver e for http(s). */
export function destinoDe(r: Resposta, base: URL | string): URL | null {
  if (r.status < 300 || r.status >= 400 || !r.headers.location) return null;
  try {
    const u = new URL(r.headers.location, base);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  } catch {
    return null;
  }
}

function descompactar(dados: Buffer, tipo: string | undefined, limite: number): { dados: Buffer; truncado: boolean } {
  if (!tipo || tipo === 'identity') return { dados, truncado: false };
  // Folga acima do limite: passar dela lança erro e indica conteúdo maior que o permitido.
  const op = { finishFlush: constants.Z_SYNC_FLUSH, maxOutputLength: Math.max(limite * 4, 20 * 1024 * 1024) };
  try {
    const aberto = tipo === 'br'
      ? brotliDecompressSync(dados, { finishFlush: constants.BROTLI_OPERATION_FLUSH, maxOutputLength: op.maxOutputLength })
      : tipo === 'deflate' ? inflateSync(dados, op) : gunzipSync(dados, op);
    return { dados: aberto.subarray(0, limite), truncado: aberto.length > limite };
  } catch {
    return { dados: Buffer.alloc(0), truncado: true };
  }
}
