import { setMaxListeners } from 'node:events';
import { networkInterfaces } from 'node:os';
import ipaddr from 'ipaddr.js';
import { aplicarAceitos, type Aceite } from './aceitos.js';
import { classificar } from './classificar.js';
import { Coletor, executarVerificacao, type Verificacao } from './coletor.js';
import type { Contexto } from './contexto.js';
import { descobrirHosts, type BuscarCertificados } from './descoberta.js';
import { dominioRaiz, type Entrada } from './entrada.js';
import { mensagemDe } from './erros.js';
import { classificarHost, type HostClassificado, type IpClassificado } from './escopo.js';
import { calcularNotaDominio, calcularNotaHost } from './nota.js';
import { portasComuns, varrerPortas, verificarServicos, type PortaHttp, type RodarNmap } from './portas.js';
import type { Dns } from './rede/dns.js';
import { ClienteHttp } from './rede/http.js';
import { detectarHttp } from './rede/sondas.js';
import type { Achado, Alvo, Execucao, NotaDominio, NotaHost, TipoHost } from './tipos.js';
import { emParalelo } from './util.js';
import { api } from './verificacoes/api.js';
import { dnsDoDominio, dnsDoHost } from './verificacoes/dns.js';
import { nuclei } from './verificacoes/nuclei.js';
import { paineis } from './verificacoes/paineis.js';
import { tlsHttps } from './verificacoes/tls.js';
import { vazamentos } from './verificacoes/vazamentos.js';
import { web } from './verificacoes/web.js';
import { VERSAO, VERSAO_ESQUEMA, VERSAO_REGRAS } from './versao.js';

const TEMPO_TOTAL = 3 * 60 * 60_000;
const MAX_PORTAS_HTTP_POR_IP = 20;
/** O que perde o valor se o servidor recusa tudo. TLS e portas não dependem disso. */
const DEPENDE_DE_CONTEUDO: Verificacao<Contexto>[] = [web, api, paineis, vazamentos];
const VERIFICACOES: Verificacao<Contexto>[] = [tlsHttps, web, api, paineis, vazamentos];

export interface HostResultado {
  host: string;
  tipo: TipoHost;
  ips: IpClassificado[];
  portas: number[];
  redirecionaPara?: string;
  nota: NotaHost;
}

export interface Resultado {
  esquema: number;
  ferramenta: { versao: string; regras: number; nmap: string | null; nuclei: string | null; templates: string | null };
  entrada: Entrada;
  inicio: string;
  fim: string;
  /** false quando foi interrompida ou passou do tempo total. */
  completo: boolean;
  rapido: boolean;
  avisos: string[];
  hosts: HostResultado[];
  execucoes: Execucao[];
  achados: Achado[];
  nota: NotaDominio;
}

export interface Opcoes {
  rapido: boolean;
  autorizados: string[];
  dns: Dns;
  certificados: BuscarCertificados;
  subfinder: (dominio: string) => Promise<string[] | null>;
  nmap: RodarNmap;
  nuclei?: boolean;
  aceitos?: Aceite[];
  versoes?: Partial<Resultado['ferramenta']>;
  sinal?: AbortSignal;
  aoProgredir?: (texto: string) => void;
  aoParcial?: (r: Resultado) => void;
  intervaloMs?: number;
  tempoSondaMs?: number;
  /** Só para o laboratório de testes. A CLI nunca preenche. */
  lab?: { permitirPrivado?: boolean; somentePortas?: number[]; portaHttps?: number; portaHttp?: number; ca?: string; semHttp?: boolean };
}

interface EstadoHost extends HostClassificado { tipo: TipoHost; redirecionaPara?: string; corpoRaiz?: string }

export async function varrer(entrada: Entrada, op: Opcoes): Promise<Resultado> {
  const { dominio } = entrada;
  const inicio = new Date().toISOString();
  const sinal = AbortSignal.any([AbortSignal.timeout(TEMPO_TOTAL), ...(op.sinal ? [op.sinal] : [])]);
  setMaxListeners(0, sinal);
  const avisar = op.aoProgredir ?? (() => {});
  const geral = new Coletor({ dominio });
  const avisos: string[] = [];
  const estados = new Map<string, EstadoHost>();
  const portasPorIp = new Map<string, number[]>();

  const montar = (completo: boolean): Resultado => {
    const hosts = [...estados.values()].map((h): HostResultado => ({
      host: h.host, tipo: h.tipo, ips: h.ips, ...(h.redirecionaPara && { redirecionaPara: h.redirecionaPara }),
      portas: [...new Set(h.ips.flatMap((i) => portasPorIp.get(i.ip) ?? []))].sort((a, b) => a - b),
      nota: calcularNotaHost(geral.execucoes.filter((e) => pertence(e.alvo, h)), geral.achados.filter((a) => pertence(a.alvo, h))),
    }));
    const aceitos = aplicarAceitos(geral.achados, op.aceitos ?? []);
    return {
      esquema: VERSAO_ESQUEMA, ferramenta: { versao: VERSAO, regras: VERSAO_REGRAS, nmap: null, nuclei: null, templates: null, ...op.versoes },
      entrada, inicio, fim: new Date().toISOString(), completo, rapido: op.rapido, avisos: [...new Set([...avisos, ...aceitos.avisos])], hosts,
      execucoes: geral.execucoes, achados: aceitos.achados, nota: calcularNotaDominio(hosts),
    };
  };

  // 1. Descoberta
  let nomes = [entrada.host];
  if (entrada.alcance === 'dominio') {
    avisar(`Procurando subdomínios de ${dominio}...`);
    const d = await descobrirHosts({ dominio, dns: op.dns, certificados: op.certificados, subfinder: op.subfinder });
    nomes = d.hosts;
    avisos.push(...d.avisos);
  }

  // 2. Escopo
  const escopo = { dns: op.dns, autorizados: op.autorizados, permitirPrivado: op.lab?.permitirPrivado ?? false };
  await emParalelo(nomes, 10, async (host) => {
    try {
      estados.set(host, { ...(await classificarHost(host, escopo)), tipo: 'sem-http' });
    } catch (e) {
      estados.set(host, { host, ips: [], cnames: [], tipo: 'indefinido' });
      geral.inconclusivo('varredura-portas', mensagemDe(e), { host });
    }
  });
  const hosts = nomes.map((n) => estados.get(n)!);
  estados.clear();
  for (const h of hosts) estados.set(h.host, h);

  avisar(`${hosts.length} host(s) no escopo:`);
  for (const h of hosts) avisar(`  ${h.host}  ${h.ips.map((i) => `${i.ip} (${descreverIp(i)})`).join(', ') || 'sem IP'}`);

  const dns = await executarVerificacao(dnsDoDominio, { dominio, dns: op.dns }, { dominio });
  geral.juntar(dns);

  // 3. Portas, por IP
  const http = new ClienteHttp({
    sinal, autorizado: (h) => op.autorizados.includes(dominioRaiz(h) ?? ''), resolver: criarResolvedor(estados, escopo),
    ...(op.intervaloMs !== undefined && { intervaloMs: op.intervaloMs }),
  });
  const httpPorIp = new Map<string, PortaHttp[]>();
  await etapaPortas();

  // 4. Hosts: porta principal
  let feitos = 0;
  await emParalelo(hosts, 4, async (h) => {
    await etapaHost(h);
    avisar(`[${++feitos}/${hosts.length}] ${h.host} concluído`);
    op.aoParcial?.(montar(false));
  });

  // 5. Outras portas HTTP, uma vez por IP
  await emParalelo([...httpPorIp], 3, async ([ip, portas]) => {
    const nomesIp = nomesDe(ip);
    const extras = portas.filter((p) => !principais().includes(p.porta) && !(p.porta === entrada.porta && nomesIp.includes(entrada.host)));
    if (extras.length > MAX_PORTAS_HTTP_POR_IP) avisos.push(`${ip} tem ${extras.length} portas HTTP; só ${MAX_PORTAS_HTTP_POR_IP} foram verificadas a fundo.`);
    for (const p of extras.slice(0, MAX_PORTAS_HTTP_POR_IP)) {
      avisar(`Verificando ${ip}:${p.porta}...`);
      await verificarHttp(estados.get(nomesIp[0]!)!, ip, p, { ip, porta: p.porta });
    }
  });

  return montar(!sinal.aborted);

  function principais(): number[] { return [op.lab?.portaHttps ?? 443, op.lab?.portaHttp ?? 80]; }
  function nomesDe(ip: string): string[] { return hosts.filter((h) => h.ips.some((i) => i.ip === ip)).map((h) => h.host); }

  async function etapaPortas(): Promise<void> {
    for (const h of hosts) {
      if (h.ips.length && h.ips.every((i) => i.tipo !== 'direto')) {
        const motivo = h.ips.every((i) => i.tipo === 'privado') ? 'Aponta para rede interna.' : 'Portas do servidor de origem não verificadas: o endereço é de uma CDN ou de outra empresa.';
        for (const r of ['varredura-portas', 'varredura-portas-completa', 'banco-exposto'] as const) geral.naoAplicavel(r, motivo, { host: h.host });
      }
    }
    const ips = [...new Set(hosts.flatMap((h) => h.ips.filter((i) => i.tipo === 'direto').map((i) => i.ip)))];
    const semIpv6 = !temIpv6();
    const alcancaveis = ips.filter((ip) => {
      if (!ip.includes(':') || !semIpv6) return true;
      geral.naoExecutado('varredura-portas-ipv6', 'Esta máquina não tem acesso à internet por IPv6.', { ip });
      avisos.push('Os endereços IPv6 não foram varridos: esta máquina não tem acesso por IPv6.');
      return false;
    });
    if (!alcancaveis.length) return;
    const comuns = op.lab?.somentePortas ?? (await portasComuns(op.nmap));
    let n = 0;
    await emParalelo(alcancaveis, 3, async (ip) => {
      avisar(`Verificando portas de ${ip}...`);
      const r = await varrerPortas(ip, { rapido: op.rapido, rodarNmap: op.nmap, comuns, sinal, ...(op.lab?.somentePortas && { somente: op.lab.somentePortas }) });
      portasPorIp.set(ip, r.abertas);
      const col = new Coletor({ ip });
      registrar(col, 'varredura-portas', r.etapa1, r.motivo);
      registrar(col, 'varredura-portas-completa', r.etapa2, r.motivo);
      try {
        httpPorIp.set(ip, await verificarServicos({ ip, nomes: nomesDe(ip), abertas: r.abertas, sinal, ...(op.tempoSondaMs && { tempoMs: op.tempoSondaMs }) }, col));
      } catch (e) {
        col.inconclusivo('banco-exposto', mensagemDe(e));
      }
      // Sem a lista de portas completa, "nada exposto" não foi provado.
      for (const e of col.execucoes) {
        if (e.regra === 'banco-exposto' && e.status === 'passou' && r.etapa1 !== 'passou') Object.assign(e, { status: 'inconclusivo', motivo: r.motivo });
      }
      geral.juntar(col);
      avisar(`Portas [${++n}/${alcancaveis.length}] ${ip}: ${r.abertas.join(', ') || 'nenhuma aberta encontrada'}`);
    });
  }

  async function etapaHost(h: EstadoHost): Promise<void> {
    const ip = ipParaHttp(h);
    if (ip && !op.lab?.semHttp) {
      const publicos = h.ips.filter((i) => i.tipo !== 'privado' && !i.ip.includes(':'));
      if (publicos.length > 1) avisos.push(`${h.host} tem ${publicos.length} IPs. As portas de todos foram consideradas, mas o conteúdo foi testado só em ${ip}.`);
      const [porta, informada] = await Promise.all([portaPrincipal(h, ip), portaInformada(h, ip)]);
      if (porta) await verificarHttp(h, ip, porta, { host: h.host, porta: porta.porta });
      if (informada) await verificarHttp(h, ip, informada, { host: h.host, porta: informada.porta });
      if (!porta && !informada) {
        const aberta = (portasPorIp.get(ip) ?? []).some((p) => principais().includes(p));
        const direto = h.ips.find((i) => i.ip === ip)?.tipo === 'direto';
        const semVarredura = !geral.execucoes.some((e) => e.regra === 'varredura-portas' && e.alvo.ip === ip && e.status === 'passou');
        const motivo = sinal.aborted ? 'Varredura interrompida.'
          : aberta || !direto || semVarredura ? 'O endereço não respondeu a HTTP nem a HTTPS.' : undefined;
        semHttp(h, motivo);
      }
    } else semHttp(h, h.tipo === 'indefinido' ? 'O DNS não respondeu.' : undefined);
    geral.juntar(await executarVerificacao(dnsDoHost, { ...h, dns: op.dns }, { host: h.host }));
  }

  /** Com motivo, o resultado é inconclusivo; sem motivo, não há serviço HTTP para testar. */
  function semHttp(h: EstadoHost, motivo?: string): void {
    for (const r of VERIFICACOES.flatMap((v) => v.regras)) {
      if (motivo) geral.inconclusivo(r, motivo, { host: h.host });
      else geral.naoAplicavel(r, 'Não há serviço HTTP neste endereço.', { host: h.host });
    }
  }

  function detectar(h: EstadoHost, ip: string, porta: number, preferir?: 'http' | 'https') {
    return detectarHttp({ ip, porta, nomes: [h.host], sinal, ...(preferir && { preferir }), ...(op.tempoSondaMs && { tempoMs: op.tempoSondaMs }) });
  }

  async function portaPrincipal(h: EstadoHost, ip: string): Promise<PortaHttp | null> {
    const [https, http80] = principais();
    const seguro = await detectar(h, ip, https!, 'https');
    if (seguro) return { porta: https!, esquema: seguro.esquema };
    const puro = await detectar(h, ip, http80!, 'http');
    return puro && { porta: http80!, esquema: puro.esquema };
  }

  /** Porta escrita na URL, quando não é uma das principais. */
  async function portaInformada(h: EstadoHost, ip: string): Promise<PortaHttp | null> {
    if (!entrada.porta || h.host !== entrada.host || principais().includes(entrada.porta)) return null;
    const r = await detectar(h, ip, entrada.porta);
    return r && { porta: entrada.porta, esquema: r.esquema };
  }

  async function verificarHttp(h: EstadoHost, ip: string, { porta, esquema }: PortaHttp, alvo: Alvo): Promise<void> {
    const padrao = esquema === 'https' ? 443 : 80;
    const base = `${esquema}://${h.host}${porta === padrao ? '' : `:${porta}`}`;
    // Portas extras são do IP: o resolvedor já fixa o host no IP certo.
    const cliente = ip === ipParaHttp(h) ? http : http.fixadoEm(h.host, ip);
    let perfil;
    try {
      perfil = await classificar(cliente, base, h.host === entrada.host ? entrada.caminhoBase : '/');
    } catch (e) {
      for (const r of VERIFICACOES.flatMap((v) => v.regras)) geral.inconclusivo(r, mensagemDe(e), alvo);
      return;
    }
    if (alvo.host) Object.assign(h, { tipo: perfil.tipo, corpoRaiz: perfil.raiz.corpo, redirecionaPara: perfil.redirecionaPara });
    const etapa1Ok = geral.execucoes.some((e) => e.regra === 'varredura-portas' && e.alvo.ip === ip && e.status === 'passou');
    const ctx: Contexto = {
      dominio, host: h.host, ip, porta, esquema, base, alvo, http: cliente, dns: op.dns, nmap: op.nmap, cnames: h.cnames, perfil, sinal,
      ...(op.lab?.ca && { ca: op.lab.ca }), ...(op.lab?.portaHttp && { porta80: op.lab.portaHttp }),
      ...(etapa1Ok && { temPorta80: portasPorIp.get(ip)!.includes(principais()[1]!), temPorta443: portasPorIp.get(ip)!.includes(principais()[0]!) }),
      ...(!alvo.host && { nomes: nomesDe(ip) }),
    };
    const doAlvo = new Coletor(alvo);
    // 403 na raiz e em caminho inexistente é bloqueio, não ausência de falhas.
    const recusouTudo = perfil.raiz.status === 403 && perfil.aleatoria.status === 403;
    if (recusouTudo) {
      doAlvo.juntar(await executarVerificacao(tlsHttps, ctx, alvo));
      for (const r of DEPENDE_DE_CONTEUDO.flatMap((v) => v.regras)) doAlvo.inconclusivo(r, RECUSOU);
    } else {
      for (const v of VERIFICACOES) doAlvo.juntar(await executarVerificacao(v, ctx, alvo));
      if (await passouABloquear(cliente, base, perfil.aleatoria.status)) {
        const regras = DEPENDE_DE_CONTEUDO.flatMap((v) => v.regras);
        for (const e of doAlvo.execucoes) if (e.status === 'passou' && regras.includes(e.regra)) Object.assign(e, { status: 'inconclusivo', motivo: 'O servidor passou a bloquear a varredura antes do fim.' });
      }
    }
    if (op.nuclei !== false && !recusouTudo) {
      doAlvo.juntar(await executarVerificacao(nuclei, { ...ctx, jaAchadas: doAlvo.achados.map((a) => a.regra) }, alvo));
    }
    geral.juntar(doAlvo);
  }
}

const RECUSOU = 'O servidor recusou todas as requisições (403). Pode ser um firewall de aplicação.';

/** Repete um caminho inexistente no fim: se a resposta virou bloqueio, o que "passou" não é confiável. */
async function passouABloquear(http: ClienteHttp, base: string, antes: number): Promise<boolean> {
  try {
    const { status } = await http.pedir(`${base}/scan-${Date.now().toString(36)}`);
    return status !== antes && [403, 429, 503].includes(status);
  } catch {
    return true;
  }
}

function registrar(col: Coletor, regra: 'varredura-portas' | 'varredura-portas-completa', status: Execucao['status'], motivo = ''): void {
  if (status === 'passou') col.passou(regra);
  else if (status === 'nao_executado') col.naoExecutado(regra, motivo);
  else col.inconclusivo(regra, motivo);
}

function pertence(a: Alvo, h: HostClassificado): boolean {
  return a.dominio !== undefined || a.host === h.host || (a.host === undefined && a.ip !== undefined && h.ips.some((i) => i.ip === a.ip));
}

/** Prefere IPv4, que funciona em qualquer rede, e nunca usa IP privado. */
function ipParaHttp(h: HostClassificado): string | undefined {
  const uteis = h.ips.filter((i) => i.tipo !== 'privado');
  return (uteis.find((i) => !i.ip.includes(':')) ?? uteis[0])?.ip;
}

function criarResolvedor(estados: Map<string, HostClassificado>, escopo: Parameters<typeof classificarHost>[1]): (host: string) => Promise<string> {
  const cache = new Map<string, Promise<string>>();
  return (host) => {
    let p = cache.get(host);
    if (!p) {
      p = (async () => {
        const ip = ipParaHttp(estados.get(host) ?? (await classificarHost(host, escopo)));
        if (!ip) throw new Error(`${host} não tem IP público.`);
        return ip;
      })();
      cache.set(host, p);
    }
    return p;
  };
}

function temIpv6(): boolean {
  return Object.values(networkInterfaces()).flat().some((i) => i && !i.internal && i.family === 'IPv6' && ipaddr.parse(i.address.split('%')[0]!).range() === 'unicast');
}

function descreverIp(i: IpClassificado): string {
  if (i.tipo === 'direto') return 'servidor próprio';
  if (i.tipo === 'privado') return 'rede interna, não testado';
  return `${i.provedor}, sem varredura de portas`;
}
