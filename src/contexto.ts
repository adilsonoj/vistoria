import type { IpClassificado } from './escopo.js';
import type { RodarNmap } from './portas.js';
import type { Dns } from './rede/dns.js';
import type { ClienteHttp, Resposta } from './rede/http.js';
import type { Alvo, TipoHost } from './tipos.js';

export interface Perfil {
  tipo: TipoHost;
  /** Resposta da raiz, já seguindo redirecionamentos dentro do escopo. */
  raiz: Resposta;
  /** Resposta de um caminho que não existe: base de comparação contra falso positivo. */
  aleatoria: Resposta;
  openapi?: { caminho: string; doc?: Record<string, any> };
  graphql?: { caminho: string; introspeccao: boolean };
  redirecionaPara?: string;
  /** Motivo, quando a busca por documentação ou GraphQL não terminou. */
  buscaIncompleta?: string;
}

/** O que uma verificação HTTP recebe. Nenhum módulo abre conexão fora daqui, exceto a leitura do certificado. */
export interface Contexto {
  dominio: string;
  host: string;
  ip: string;
  porta: number;
  esquema: 'http' | 'https';
  /** Ex.: https://api.exemplo.com.br:8443 */
  base: string;
  alvo: Alvo;
  http: ClienteHttp;
  dns: Dns;
  nmap: RodarNmap;
  cnames: string[];
  perfil: Perfil;
  sinal?: AbortSignal;
  /** Autoridade certificadora extra e porta HTTP trocada: só para testes. */
  ca?: string;
  porta80?: number;
  /** false quando a varredura de portas provou que não há HTTP na porta 80. */
  temPorta80?: boolean;
  /** false quando a varredura de portas provou que a porta 443 está fechada. */
  temPorta443?: boolean;
  /** Hosts que apontam para o mesmo IP, em verificação feita por IP. */
  nomes?: string[];
}

export interface ContextoHost {
  host: string;
  dns: Dns;
  cnames: string[];
  ips: IpClassificado[];
  corpoRaiz?: string;
}
