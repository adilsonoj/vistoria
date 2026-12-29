import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { rodar } from '../rede/processo.js';
import type { RegraId } from '../regras.js';
import type { Achado, Gravidade } from '../tipos.js';

/** Versão fixa: trocar muda o que é detectado, então altere junto VERSAO_REGRAS. */
export const VERSAO_TEMPLATES = 'v10.5.5';
export const PASTA_TEMPLATES = join(homedir(), '.local', 'share', 'scan-cli', `nuclei-templates-${VERSAO_TEMPLATES}`);
const PASTAS = ['http/exposures', 'http/misconfiguration', 'http/exposed-panels', 'http/takeovers'];
const GRAVIDADES: Record<string, Gravidade> = { critical: 'critico', high: 'alto', medium: 'medio', low: 'baixo', info: 'info' };

/** Templates que repetem uma verificação própria. */
const EQUIVALENTES: [RegExp, RegraId[]][] = [
  [/git-(config|head|logs)|exposed-git/, ['git-exposto']],
  [/dotenv|env-file|-env$/, ['env-exposto']],
  [/swagger|openapi|redoc/, ['openapi-publico']],
  [/graphql.*(introspection|detect)/, ['graphql-introspeccao']],
  [/cors-misconfig/, ['cors-permissivo']],
  [/takeover/, ['cname-orfao']],
  [/springboot|actuator/, ['actuator-exposto']],
  [/phpinfo|server-status|nginx-status/, ['status-exposto']],
  [/(sql|db|database)-dump|backup/, ['backup-exposto']],
  [/docker-compose/, ['arquivo-config-exposto']],
  [/panel|dashboard|login|traefik|grafana|keycloak|n8n|portainer|rabbitmq|eureka|prometheus|jenkins|kibana/, ['painel-sem-login', 'painel-publico']],
  [/elasticsearch|docker-api|couchdb|meilisearch/, ['servico-sem-autenticacao']],
];

export function argumentosNuclei(url: string, templates: string): string[] {
  return [
    '-u', url, '-jsonl', '-silent', '-nc', '-duc', '-ni', '-lna', '-dr', '-rl', '10', '-c', '5', '-timeout', '10', '-retries', '1',
    // Todas as gravidades seriam milhares de requisições por host. As menores são cobertas pelas verificações próprias.
    '-s', 'medium,high,critical',
    ...PASTAS.flatMap((p) => ['-t', join(templates, p)]),
    '-etags', 'intrusive,dos,fuzz,fuzzing,bruteforce,default-login', '-eid', 'http-missing-security-headers',
  ];
}

type Item = Pick<Achado, 'gravidade' | 'confianca' | 'titulo' | 'impacto' | 'correcao' | 'evidencia'> & { local: string };

export function converterNuclei(saida: string, jaAchadas: RegraId[]): Item[] {
  const itens = new Map<string, Item>();
  for (const linha of saida.split('\n')) {
    let j: any;
    try { j = JSON.parse(linha); } catch { continue; }
    const id = j?.['template-id'];
    if (typeof id !== 'string' || itens.has(id)) continue;
    if (EQUIVALENTES.some(([re, regras]) => re.test(id) && regras.some((r) => jaAchadas.includes(r)))) continue;
    itens.set(id, {
      local: id, gravidade: GRAVIDADES[j.info?.severity] ?? 'info', confianca: 'media',
      titulo: String(j.info?.name ?? id), impacto: String(j.info?.impact ?? j.info?.description ?? 'Sem descrição.').trim(),
      correcao: String(j.info?.remediation ?? 'Confirme o achado e restrinja o acesso ao recurso.').trim(),
      evidencia: `Teste do Nuclei: ${id}\nEndereço: ${j['matched-at'] ?? ''}`,
    });
  }
  return [...itens.values()];
}

/** Roda depois das demais, para não repetir achados. */
export const nuclei: Verificacao<Contexto & { jaAchadas: RegraId[] }> = {
  nome: 'Nuclei',
  regras: ['nuclei'],
  aplicavel: () => true,
  async executar({ base, sinal, jaAchadas }, col) {
    if (!existsSync(PASTA_TEMPLATES)) { col.naoExecutado('nuclei', 'O Nuclei ou seus testes não estão instalados. Rode: scan doctor'); return; }
    const r = await rodar('nuclei', argumentosNuclei(base, PASTA_TEMPLATES), { tempoMs: 15 * 60_000, ...(sinal && { sinal }) });
    if (r.fim === 'ausente') { col.naoExecutado('nuclei', 'O Nuclei não está instalado. Rode: scan doctor'); return; }
    const itens = converterNuclei(r.saida, jaAchadas);
    for (const i of itens) col.falhou('nuclei', i);
    if (r.fim !== 'normal' || r.codigo !== 0) col.inconclusivo('nuclei', r.fim === 'tempo' ? 'O tempo limite do Nuclei acabou.' : 'O Nuclei terminou com erro.');
    else if (!itens.length) col.passou('nuclei');
  },
};
