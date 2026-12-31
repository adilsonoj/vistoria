import type { RegraId } from './regras.js';

export type Gravidade = 'critico' | 'alto' | 'medio' | 'baixo' | 'info';
export type Confianca = 'alta' | 'media' | 'baixa';
export type Categoria = 'portas' | 'vazamentos' | 'tls' | 'web' | 'api' | 'dns';
export type Status = 'passou' | 'falhou' | 'inconclusivo' | 'nao_executado' | 'nao_aplicavel';
export type TipoEscopo = 'borda' | 'terceiro' | 'privado' | 'direto';
export type TipoHost = 'web' | 'api' | 'ambos' | 'redireciona' | 'indefinido' | 'sem-http';
export type Letra = 'A' | 'B' | 'C' | 'D' | 'F';

/** `dominio` vale para todos os hosts; `ip` sem `host` vale para todos os hosts daquele IP. */
export interface Alvo {
  dominio?: string;
  host?: string;
  ip?: string;
  porta?: number;
}

export interface Execucao {
  regra: RegraId;
  categoria: Categoria;
  alvo: Alvo;
  status: Status;
  motivo?: string;
}

export interface Achado {
  id: string;
  regra: RegraId;
  categoria: Categoria;
  alvo: Alvo;
  local?: string;
  gravidade: Gravidade;
  confianca: Confianca;
  titulo: string;
  impacto: string;
  correcao: string;
  evidencia: string;
  /** Reservado para quando houver leitura de configuração. */
  causa?: string;
  /** Risco que o usuário decidiu manter por um tempo. Não aciona o --fail-on. */
  aceito?: { motivo: string; ate: string };
}

export interface NotaCategoria {
  /** null quando nada foi concluído ou a categoria não se aplica. */
  nota: number | null;
  aplicavel: boolean;
  cobertura: number | null;
}

export interface NotaHost {
  valor: number | null;
  letra: Letra | null;
  inconclusiva: boolean;
  /** Preenchido quando a nota é inconclusiva, mas já há um achado alto confirmado. */
  maximo?: Letra;
  motivo?: string;
  /** Nada além do DNS para avaliar. Não conta como host inconclusivo. */
  semServico?: true;
  cobertura: number;
  categorias: Record<Categoria, NotaCategoria>;
}

export interface NotaDominio {
  valor: number | null;
  letra: Letra | null;
  inconclusiva: boolean;
  piorHost?: string;
  hostsInconclusivos: number;
}
