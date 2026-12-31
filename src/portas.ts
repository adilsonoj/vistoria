import { isIPv6 } from 'node:net';
import type { Coletor } from './coletor.js';
import { rodar, type SaidaProcesso } from './rede/processo.js';
import { detectarHttp, sondar, type Protocolo } from './rede/sondas.js';
import type { Status } from './tipos.js';
import { emParalelo } from './util.js';

const TEMPO_POR_IP = 20 * 60_000;
const MAX_ABERTAS = 500;
const MAX_DESCONHECIDAS = 30;

/** `aberta`: sem sonda própria; só registra a porta. `http`: tratada pelas verificações de painéis. */
const SENSIVEIS: Record<number, Protocolo | 'http' | 'aberta'> = {
  21: 'saudacao', 23: 'saudacao', 445: 'aberta', 1433: 'aberta', 1521: 'aberta', 2375: 'http', 2376: 'http', 2379: 'http',
  3306: 'mysql', 3389: 'rdp', 5432: 'postgres', 5433: 'postgres', 5672: 'amqp', 5900: 'saudacao', 5984: 'http', 6379: 'redis',
  6380: 'redis', 7700: 'http', 8123: 'http', 9092: 'aberta', 9200: 'http', 10250: 'http', 11211: 'memcached', 15672: 'http',
  27017: 'mongodb', 27018: 'mongodb', 27019: 'mongodb',
};
const PORTAS_WEB = [80, 443];
const PORTAS_EXTRAS = [3000, 3001, 4000, 5000, 5601, 5678, 8000, 8080, 8081, 8443, 8888, 9000, 9001, 9090, 9100, 9443];
const TODOS: Protocolo[] = ['redis', 'postgres', 'mongodb', 'mysql', 'amqp', 'memcached'];
const NOMES: Record<Protocolo, string> = {
  redis: 'Redis', postgres: 'Postgres', mongodb: 'MongoDB', mysql: 'MySQL', amqp: 'RabbitMQ (AMQP)', memcached: 'Memcached',
  saudacao: 'Serviço de acesso remoto', rdp: 'Área de trabalho remota (RDP)',
};

export type RodarNmap = (args: string[], tempoMs: number, sinal?: AbortSignal) => Promise<SaidaProcesso>;

export const nmapReal: RodarNmap = (args, tempoMs, sinal) => rodar('nmap', args, { tempoMs, ...(sinal && { sinal }) });

export function lerNmap(xml: string): { abertas: number[]; completo: boolean } {
  const abertas = [...xml.matchAll(/<port protocol="tcp" portid="(\d+)"><state state="open"/g)].map((m) => Number(m[1]));
  return { abertas, completo: /<finished [^>]*exit="success"/.test(xml) && !/timedout="true"/.test(xml) };
}

/** Pergunta ao próprio nmap quais são as 1.000 portas mais comuns. */
export async function portasComuns(rodarNmap: RodarNmap): Promise<number[]> {
  const r = await rodarNmap(['-oG', '-', '-v', '--top-ports', '1000'], 15_000);
  const lista = /TCP\(\d+;([\d,-]+)/.exec(r.saida)?.[1] ?? '1-1024';
  return lista.split(',').flatMap((p) => {
    const [i, f = i] = p.split('-').map(Number) as [number, number?];
    return Array.from({ length: f! - i + 1 }, (_, n) => i + n);
  });
}

export interface ResultadoPortas { abertas: number[]; etapa1: Status; etapa2: Status; motivo?: string }

interface OpcoesPortas {
  rapido: boolean;
  rodarNmap: RodarNmap;
  comuns: number[];
  sinal?: AbortSignal;
  /** Só para o laboratório: limita a varredura a estas portas. */
  somente?: number[];
}

export async function varrerPortas(ip: string, op: OpcoesPortas): Promise<ResultadoPortas> {
  const inicio = Date.now();
  const base = ['-sT', '-Pn', '-n', '-T4', '--max-retries', '2', '--max-rate', '500', '-oX', '-', ...(isIPv6(ip) ? ['-6'] : [])];
  const primeira = compactar(op.somente ?? [...op.comuns, ...Object.keys(SENSIVEIS).map(Number), ...PORTAS_EXTRAS]);
  const etapa = async (args: string[]) => {
    const r = await op.rodarNmap([...base, ...args, ip], Math.max(1000, TEMPO_POR_IP - (Date.now() - inicio)), op.sinal);
    const lido = lerNmap(r.saida);
    const motivo = r.fim === 'ausente' ? 'O nmap não está instalado.'
      : r.fim === 'tempo' ? 'O tempo limite acabou antes do fim.'
        : r.fim === 'interrompido' ? 'Varredura interrompida.'
          : lido.abertas.length > MAX_ABERTAS ? 'O firewall responde em quase todas as portas, então não dá para saber quais estão abertas.'
            : r.codigo !== 0 || !lido.completo ? `O nmap terminou com erro. ${r.erro.trim().split('\n')[0] ?? ''}`.trim() : undefined;
    const status: Status = r.fim === 'ausente' ? 'nao_executado' : motivo ? 'inconclusivo' : 'passou';
    return { abertas: lido.abertas.slice(0, MAX_ABERTAS), status, motivo };
  };

  const um = await etapa(['-p', primeira]);
  if (um.status !== 'passou') return { abertas: um.abertas, etapa1: um.status, etapa2: 'nao_executado', motivo: um.motivo! };
  if (op.rapido || op.somente) return { abertas: um.abertas, etapa1: 'passou', etapa2: 'nao_executado', motivo: 'Modo rápido: só as portas mais comuns foram testadas.' };
  const dois = await etapa(['-p', '1-65535', '--exclude-ports', primeira]);
  return {
    abertas: [...new Set([...um.abertas, ...dois.abertas])].sort((a, b) => a - b),
    etapa1: 'passou', etapa2: dois.status, ...(dois.motivo && { motivo: dois.motivo }),
  };
}

function compactar(portas: number[]): string {
  const o = [...new Set(portas)].sort((a, b) => a - b);
  const faixas: [number, number][] = [];
  for (const p of o) {
    const u = faixas.at(-1);
    if (u && p === u[1] + 1) u[1] = p;
    else faixas.push([p, p]);
  }
  return faixas.map(([i, f]) => (i === f ? `${i}` : `${i}-${f}`)).join(',');
}

export interface PortaHttp { porta: number; esquema: 'http' | 'https' }

/** Identifica o que responde em cada porta aberta e devolve as portas HTTP. */
export async function verificarServicos(
  p: { ip: string; nomes: string[]; abertas: number[]; sinal?: AbortSignal; tempoMs?: number }, col: Coletor,
): Promise<PortaHttp[]> {
  const http: PortaHttp[] = [];
  let desconhecidas = 0;
  let ignoradas = 0;
  let expostos = 0;
  await emParalelo(p.abertas, 5, async (porta) => {
    if (p.sinal?.aborted) throw new Error('Varredura interrompida.');
    const op = { ...p, porta };
    const alvo = { ip: p.ip, porta };
    const conhecido = SENSIVEIS[porta];
    let talvezMongo: PortaHttp | undefined;
    if (!conhecido || conhecido === 'http') {
      const r = await detectarHttp({ ...op, ...(porta === 443 && { preferir: 'https' as const }), ...(porta === 80 && { preferir: 'http' as const }) });
      // O aviso é só uma pista: se a sonda não confirmar o banco, a porta volta a ser tratada como HTTP.
      if (r?.avisoMongo && !conhecido) talvezMongo = { porta, esquema: r.esquema };
      else if (r) http.push({ porta, esquema: r.esquema });
      // Um 404 pode ser só o proxy respondendo por uma porta que também publica um banco.
      if (r && !talvezMongo && (conhecido || r.status !== 404 || PORTAS_WEB.includes(porta))) return;
    }
    if (porta === 22 || porta === 25 || porta === 465 || porta === 587 || porta === 53) return;
    if (!conhecido && !talvezMongo && ++desconhecidas > MAX_DESCONHECIDAS) { ignoradas++; return; }

    const testar = talvezMongo ? ['mongodb' as const] : !conhecido ? TODOS : conhecido === 'http' || conhecido === 'aberta' ? [] : [conhecido];
    let achou = false;
    for (const protocolo of testar) {
      const respostas = await sondar(protocolo, conhecido ? op : { ...op, tempoMs: p.tempoMs ?? 2000 });
      const nome = NOMES[protocolo];
      for (const r of respostas) {
        const d = { alvo, evidencia: r.detalhe + (r.via ? ` Resposta obtida pelo nome ${r.via}.` : ''), ...(r.via && { local: r.via }) };
        if (protocolo === 'saudacao' || protocolo === 'rdp') col.falhou('acesso-administrativo-exposto', d);
        else if (r.estado === 'sem-senha') col.falhou('servico-sem-autenticacao', { ...d, titulo: `${nome} aceita comandos sem senha` });
        else col.falhou('banco-exposto', { ...d, titulo: `${nome} acessível pela internet` });
      }
      if (!respostas.length) continue;
      achou = true;
      expostos++;
      break;
    }
    if (!achou && talvezMongo) http.push(talvezMongo);
    if (!achou && conhecido) col.falhou('porta-sensivel-aberta', { alvo, evidencia: `A porta ${porta} aceitou a conexão, mas o serviço não respondeu.` });
  });
  if (ignoradas) col.inconclusivo('banco-exposto', `${ignoradas} porta(s) aberta(s) não foram identificadas.`);
  else if (!expostos) col.passou('banco-exposto');
  return http.sort((a, b) => a.porta - b.porta);
}
