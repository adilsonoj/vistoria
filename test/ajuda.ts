import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import net, { type AddressInfo, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls, { type TLSSocket } from 'node:tls';
import { afterEach } from 'vitest';
import type { Dns } from '../src/rede/dns.js';
import { ClienteHttp } from '../src/rede/http.js';

const abertos: { close(): unknown; closeAllConnections?(): void }[] = [];
afterEach(() => {
  for (const s of abertos.splice(0)) { s.closeAllConnections?.(); s.close(); }
});

export type Rota = (req: IncomingMessage, res: ServerResponse) => void;

export async function servidor(rota: Rota): Promise<number> {
  const s = http.createServer(rota);
  abertos.push(s);
  await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok));
  return (s.address() as AddressInfo).port;
}

/** Responde pelo caminho; o que não existe recebe 404. */
export function paginas(mapa: Record<string, string | { status?: number; headers?: Record<string, string | string[]>; corpo?: string | Buffer }>): Rota {
  return (req, res) => {
    const p = mapa[req.url!.split('?')[0]!];
    if (p === undefined) { res.writeHead(404, { 'content-type': 'text/plain' }).end('404 page not found'); return; }
    const r = typeof p === 'string' ? { corpo: p } : p;
    res.writeHead(r.status ?? 200, { 'content-type': 'text/html', ...r.headers }).end(r.corpo ?? '');
  };
}

export async function servidorTcp(ao: (s: Socket) => void): Promise<number> {
  const conexoes = new Set<Socket>();
  const s = net.createServer((c) => { conexoes.add(c); c.on('error', () => {}); ao(c); });
  abertos.push({ close: () => { for (const c of conexoes) c.destroy(); s.close(); } });
  await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok));
  return (s.address() as AddressInfo).port;
}

export function cliente(p: Partial<ConstructorParameters<typeof ClienteHttp>[0]> = {}): ClienteHttp {
  return new ClienteHttp({ resolver: async () => '127.0.0.1', autorizado: (h) => h.endsWith('lab.test'), intervaloMs: 0, ...p });
}

export function dnsFalso(p: Partial<Record<'a' | 'aaaa' | 'cname' | 'txt' | 'caa', Record<string, string[] | Error>>> & { ds?: boolean | null; inexistentes?: string[] } = {}): Dns {
  const ler = (t: 'a' | 'aaaa' | 'cname' | 'txt' | 'caa') => async (h: string) => {
    const v = p[t]?.[h] ?? [];
    if (v instanceof Error) throw v;
    return v;
  };
  return {
    a: ler('a'), aaaa: ler('aaaa'), cname: ler('cname'), txt: ler('txt'), caa: ler('caa'),
    temDs: async () => p.ds ?? null,
    existe: async (h) => !p.inexistentes?.includes(h),
  };
}

let par: { key: string; cert: string } | undefined;
/** Certificado autoassinado para *.lab.test, criado uma vez por arquivo de teste. */
export function certificado(): { key: string; cert: string } {
  if (!par) {
    const d = mkdtempSync(join(tmpdir(), 'scan-cert-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '90',
      '-subj', '/CN=lab.test', '-addext', 'subjectAltName=DNS:lab.test,DNS:*.lab.test', '-keyout', join(d, 'k'), '-out', join(d, 'c')], { stdio: 'ignore' });
    par = { key: readFileSync(join(d, 'k'), 'utf8'), cert: readFileSync(join(d, 'c'), 'utf8') };
  }
  return par;
}

/** Servidor que só aceita uma versão antiga de TLS. */
export const ANTIGO = (v: 'TLSv1' | 'TLSv1.1'): tls.TlsOptions => ({ minVersion: v, maxVersion: v, ciphers: 'DEFAULT:@SECLEVEL=0' });

export async function servidorTls(ao: (s: TLSSocket) => void, op: tls.TlsOptions = {}): Promise<number> {
  const conexoes = new Set<TLSSocket>();
  const s = tls.createServer({ ...certificado(), ...op }, (c) => { conexoes.add(c); c.on('error', () => {}); ao(c); });
  s.on('tlsClientError', () => {});
  abertos.push({ close: () => { for (const c of conexoes) c.destroy(); s.close(); } });
  await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok));
  return (s.address() as AddressInfo).port;
}
