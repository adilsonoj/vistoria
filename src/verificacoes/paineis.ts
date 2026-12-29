import { lerJson } from '../classificar.js';
import type { Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { mensagemDe } from '../erros.js';
import { ErroBloqueio, type Resposta } from '../rede/http.js';

interface Assinatura {
  nome: string;
  caminho: string;
  regra: 'painel-sem-login' | 'painel-publico' | 'servico-sem-autenticacao';
  testar: (r: Resposta, json: any) => unknown;
}
const titulo = (r: Resposta, re: RegExp) => re.test(/<title[^>]{0,200}>([^<]{0,300})/i.exec(r.corpo)?.[1] ?? '');

/** As de acesso aberto vêm antes: se uma casar, a tela de login do mesmo produto é ignorada. */
const ASSINATURAS: Assinatura[] = [
  { nome: 'Docker', caminho: '/version', regra: 'servico-sem-autenticacao', testar: (_r, j) => j?.ApiVersion && j?.MinAPIVersion },
  { nome: 'Elasticsearch', caminho: '/', regra: 'servico-sem-autenticacao', testar: (_r, j) => j?.cluster_name && j?.version?.lucene_version },
  { nome: 'CouchDB', caminho: '/_all_dbs', regra: 'servico-sem-autenticacao', testar: (r, j) => Array.isArray(j) && /couchdb/i.test(String(r.headers.server)) },
  { nome: 'Meilisearch', caminho: '/indexes', regra: 'servico-sem-autenticacao', testar: (_r, j) => Array.isArray(j?.results) && 'limit' in j && 'offset' in j && 'total' in j && j.results.every((x: any) => 'primaryKey' in x) && j.results.length > 0 },
  { nome: 'etcd', caminho: '/version', regra: 'servico-sem-autenticacao', testar: (_r, j) => j?.etcdserver },
  { nome: 'Traefik', caminho: '/api/overview', regra: 'painel-sem-login', testar: (_r, j) => j?.http?.routers },
  { nome: 'Eureka', caminho: '/', regra: 'painel-sem-login', testar: (r) => titulo(r, /^\s*Eureka\s*$/) },
  { nome: 'Spring Config Server', caminho: '/application/default', regra: 'painel-sem-login', testar: (_r, j) => j?.profiles && Array.isArray(j?.propertySources) },
  { nome: 'n8n (configuração inicial pendente)', caminho: '/rest/settings', regra: 'painel-sem-login', testar: (_r, j) => j?.data?.userManagement?.showSetupOnFirstLoad === true },
  { nome: 'Prometheus', caminho: '/api/v1/status/buildinfo', regra: 'painel-sem-login', testar: (_r, j) => j?.data?.goVersion },
  { nome: 'Grafana', caminho: '/api/org', regra: 'painel-sem-login', testar: (_r, j) => typeof j?.id === 'number' && typeof j?.name === 'string' && 'address' in j },
  { nome: 'Jenkins', caminho: '/api/json', regra: 'painel-sem-login', testar: (_r, j) => String(j?._class).startsWith('hudson.') },
  { nome: 'Kibana', caminho: '/api/spaces/space', regra: 'painel-sem-login', testar: (r, j) => Array.isArray(j) && r.headers['kbn-name'] },
  { nome: 'Mongo Express', caminho: '/', regra: 'painel-sem-login', testar: (r) => titulo(r, /Mongo Express/) },
  { nome: 'Bull Dashboard', caminho: '/admin/queues', regra: 'painel-sem-login', testar: (r) => titulo(r, /Bull(MQ)? Dashboard/) },
  { nome: 'Traefik', caminho: '/dashboard/', regra: 'painel-publico', testar: (r) => titulo(r, /^\s*Traefik\s*$/) },
  { nome: 'Keycloak', caminho: '/admin/master/console/', regra: 'painel-publico', testar: (r) => titulo(r, /Keycloak/) },
  { nome: 'Keycloak', caminho: '/auth/admin/master/console/', regra: 'painel-publico', testar: (r) => titulo(r, /Keycloak/) },
  { nome: 'n8n', caminho: '/', regra: 'painel-publico', testar: (r) => titulo(r, /^\s*n8n\b/) },
  { nome: 'Portainer', caminho: '/', regra: 'painel-publico', testar: (r) => titulo(r, /Portainer/) },
  { nome: 'Grafana', caminho: '/login', regra: 'painel-publico', testar: (r) => titulo(r, /^\s*Grafana\s*$/) },
  { nome: 'RabbitMQ', caminho: '/', regra: 'painel-publico', testar: (r) => titulo(r, /RabbitMQ Management/) },
  { nome: 'MinIO', caminho: '/', regra: 'painel-publico', testar: (r) => titulo(r, /MinIO Console/) },
  { nome: 'pgAdmin', caminho: '/login', regra: 'painel-publico', testar: (r) => titulo(r, /pgAdmin/) },
  { nome: 'phpMyAdmin', caminho: '/phpmyadmin/', regra: 'painel-publico', testar: (r) => titulo(r, /phpMyAdmin/) },
  { nome: 'Adminer', caminho: '/adminer.php', regra: 'painel-publico', testar: (r) => titulo(r, /Adminer/) },
  { nome: 'Jenkins', caminho: '/login', regra: 'painel-publico', testar: (r) => r.headers['x-jenkins'] },
];

export const paineis: Verificacao<Contexto> = {
  nome: 'Painéis',
  regras: ['painel-sem-login', 'painel-publico'],
  aplicavel: () => true,
  async executar({ http, base, perfil }, col) {
    const respostas = new Map<string, Resposta | null>();
    const achados = new Set<string>();
    let erro: string | undefined;
    for (const a of ASSINATURAS) {
      const produto = a.nome.split(' (')[0]!;
      if (achados.has(produto)) continue;
      let r = respostas.get(a.caminho);
      if (r === undefined) {
        try {
          r = await http.pedir(base + a.caminho, { seguir: true, limite: 256 * 1024 });
        } catch (e) {
          if (e instanceof ErroBloqueio) throw e;
          erro = mensagemDe(e);
          r = null;
        }
        respostas.set(a.caminho, r);
      }
      if (!r || r.status !== 200 || new URL(r.url).hostname !== new URL(base).hostname) continue;
      // Mesma resposta para qualquer caminho só vale como evidência na raiz.
      if (a.caminho !== '/' && r.corpo === perfil.aleatoria.corpo) continue;
      if (!a.testar(r, lerJson(r))) continue;
      achados.add(produto);
      const aberto = a.regra !== 'painel-publico';
      col.falhou(a.regra, {
        local: `${produto} ${a.caminho}`,
        titulo: a.regra === 'servico-sem-autenticacao' ? `${a.nome} aceita comandos sem senha` : aberto ? `${a.nome}: painel aberto sem login` : `${a.nome}: tela de login aberta para a internet`,
        evidencia: `${base}${a.caminho} respondeu ${aberto ? 'com dados do sistema, sem pedir login' : 'com a tela do painel'}.`,
      });
    }
    for (const regra of ['painel-sem-login', 'painel-publico'] as const) {
      if (col.achados.some((x) => x.regra === regra)) continue;
      if (erro) col.inconclusivo(regra, erro);
      else col.passou(regra);
    }
  },
};
