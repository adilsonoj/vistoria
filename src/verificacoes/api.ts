import { randomBytes } from 'node:crypto';
import { ehHtml } from '../classificar.js';
import type { Coletor, Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { mensagemDe } from '../erros.js';
import { ErroBloqueio, type Resposta } from '../rede/http.js';
import { versoesEm } from './web.js';

const MAX_OPERACOES = 30;
const MAX_CORS = 5;
const ORIGEM_TESTE = 'https://origem-de-teste.example';
/** GET que, pelo nome, pode executar uma ação. Nunca é chamado. */
const PARECE_ACAO = /log-?out|sign-?out|delet|remov|send|enviar|run|exec|trigger|cron|job|hook|callback|reset|sync|export|import|start|stop|restart|refresh|generat|gerar|process|cancel|confirm|approv|aprovar|pay|revok|clear|flush|purge|migrat|seed/i;
/** Trechos típicos de cada linguagem. Aplicados por linha curta, para um corpo hostil não travar o processo. */
const STACK = /\.(?:[cm]?[jt]sx?):\d{1,6}:\d{1,6}|Traceback \(most recent call last\)|\([\w$]{1,60}\.java:\d{1,6}\)|\.php(?:\(\d{1,6}\)| on line \d)|goroutine \d{1,9} \[|\.cs:line \d/;

function acharStack(corpo: string): string | undefined {
  return corpo.slice(0, 200_000).split(/\r?\n|\\n/, 1000).map((l) => l.slice(0, 500)).find((l) => STACK.test(l))?.trim();
}

export const api: Verificacao<Contexto> = {
  nome: 'API',
  regras: ['openapi-publico', 'graphql-introspeccao', 'cors-permissivo', 'stack-trace', 'versao-exposta-api', 'limite-nao-observado', 'api-sem-autenticacao'],
  aplicavel: ({ perfil: { tipo, redirecionaPara } }) =>
    // Um endereço não identificado pode ser uma API fechada: sem testar, ele pareceria aprovado.
    tipo === 'redireciona' ? `Redireciona para ${redirecionaPara}.` : tipo === 'web' ? 'Não foi identificada uma API neste endereço.' : true,

  async executar(ctx, col) {
    const { perfil, http, base } = ctx;
    if (perfil.openapi) col.falhou('openapi-publico', { local: perfil.openapi.caminho, evidencia: `${base}${perfil.openapi.caminho} mostra a documentação sem login.` });
    else if (perfil.buscaIncompleta) col.inconclusivo('openapi-publico', perfil.buscaIncompleta);
    else col.passou('openapi-publico');

    if (!perfil.graphql && perfil.buscaIncompleta) col.inconclusivo('graphql-introspeccao', perfil.buscaIncompleta);
    else if (!perfil.graphql) col.naoAplicavel('graphql-introspeccao', 'Não foi encontrado GraphQL.');
    else if (perfil.graphql.introspeccao) col.falhou('graphql-introspeccao', { local: perfil.graphql.caminho, evidencia: `${base}${perfil.graphql.caminho} respondeu à consulta de tipos.` });
    else col.passou('graphql-introspeccao');

    let consultas: Consultas;
    try {
      consultas = consultasProtegidas(ctx);
    } catch {
      consultas = { motivo: 'A documentação está malformada.', inconclusivo: true };
    }
    const comOrigem = await cors(ctx, 'caminhos' in consultas ? consultas.caminhos : [], col);

    // O "%ff" é um caminho inválido comum, que revela frameworks em modo de desenvolvimento.
    const invalida = await http.pedir(`${base}/scan-${randomBytes(4).toString('hex')}%ff`);
    const comStack = [perfil.aleatoria, invalida, perfil.raiz].find((r) => r.status >= 400 && acharStack(r.corpo));
    if (comStack) col.falhou('stack-trace', { evidencia: `Resposta ${comStack.status}: ${acharStack(comStack.corpo)!.slice(0, 200)}` });
    else col.passou('stack-trace');

    const comLimite = [perfil.raiz, perfil.aleatoria, ...comOrigem].some((r) => Object.keys(r.headers).some((n) => /^(x-)?ratelimit|^x-rate-limit/.test(n)));
    if (comLimite) col.passou('limite-nao-observado');
    else col.falhou('limite-nao-observado', { evidencia: 'Nenhum header de limite nas respostas normais.' });

    const versoes = [...new Set([perfil.raiz, perfil.aleatoria, invalida].flatMap((r) => versoesEm(r.headers)))];
    if (perfil.tipo === 'ambos') col.naoAplicavel('versao-exposta-api', 'Conferida na verificação da página web.');
    else if (versoes.length) col.falhou('versao-exposta-api', { evidencia: versoes.join('\n') });
    else col.passou('versao-exposta-api');

    await operacoes(ctx, consultas, col);
  },
};

/** A configuração de CORS costuma mudar entre a raiz, a API e a documentação. Devolve as respostas recebidas. */
async function cors({ perfil, http, base }: Contexto, consultas: string[], col: Coletor): Promise<Resposta[]> {
  const caminhos = ['/api', perfil.openapi?.caminho, perfil.graphql?.caminho, ...consultas.slice(0, MAX_CORS)].filter((c) => c !== undefined);
  const respostas: Resposta[] = [];
  const abertos: { url: string; credenciais: boolean }[] = [];
  let erro: string | undefined;
  for (const url of new Set([perfil.raiz.url, ...caminhos.map((c) => base + c)])) {
    try {
      const r = await http.pedir(url, { headers: { origin: ORIGEM_TESTE }, limite: 64 * 1024 });
      respostas.push(r);
      if (r.headers['access-control-allow-origin'] === ORIGEM_TESTE) abertos.push({ url, credenciais: r.headers['access-control-allow-credentials'] === 'true' });
    } catch (e) {
      if (e instanceof ErroBloqueio) throw e;
      erro = mensagemDe(e);
    }
  }
  const graves = abertos.filter((a) => a.credenciais);
  if (abertos.length) {
    col.falhou('cors-permissivo', {
      gravidade: graves.length ? 'alto' : 'baixo',
      ...(graves.length && { titulo: 'CORS aceita qualquer origem com credenciais', impacto: 'Um site malicioso pode ler dados do usuário logado.' }),
      evidencia: `Origem enviada: ${ORIGEM_TESTE}\nO servidor aceitou essa origem${graves.length ? ' com credenciais' : ', sem credenciais'} em:\n${(graves.length ? graves : abertos).map((a) => a.url).join('\n')}`,
    });
  } else if (erro) col.inconclusivo('cors-permissivo', erro);
  else col.passou('cors-permissivo');
  return respostas;
}

type Consultas = { caminhos: string[] } | { motivo: string; inconclusivo?: true };

/** Consultas da documentação que exigem login e podem ser chamadas sem risco, já com o prefixo. */
function consultasProtegidas({ perfil, base }: Contexto): Consultas {
  const doc = perfil.openapi?.doc;
  if (!doc) return { motivo: 'Não há documentação pública legível para conferir.' };
  const exige = (s: unknown) => Array.isArray(s) && s.length > 0 && s.every((x) => x && Object.keys(x).length > 0);
  const prefixo = prefixoDe(doc, base, perfil.openapi!.caminho);
  if (prefixo === null) return { motivo: 'A documentação aponta para outro servidor.' };

  const alvos = Object.entries(doc.paths as Record<string, any>).filter(([caminho, item]) => {
    const op = item?.get;
    const params = [...(item?.parameters ?? []), ...(op?.parameters ?? [])];
    return op && exige(op.security ?? doc.security) && caminho.startsWith('/') && !caminho.includes('{') && !PARECE_ACAO.test(`${caminho} ${op.operationId ?? ''}`)
      && !params.some((p: any) => p?.required || p?.$ref);
  }).slice(0, MAX_OPERACOES);
  return alvos.length ? { caminhos: alvos.map(([c]) => prefixo + c) } : { motivo: 'A documentação não lista consultas simples que exijam login.' };
}

async function operacoes({ perfil, http, base }: Contexto, consultas: Consultas, col: Coletor): Promise<void> {
  if ('motivo' in consultas) {
    if (consultas.inconclusivo) col.inconclusivo('api-sem-autenticacao', consultas.motivo);
    else col.naoAplicavel('api-sem-autenticacao', consultas.motivo);
    return;
  }
  let falhas = 0;
  for (const caminho of consultas.caminhos) {
    const r = await http.pedir(base + caminho, { limite: 64 * 1024 });
    const generica = r.corpo === perfil.aleatoria.corpo || ehHtml(r);
    if (r.status < 200 || r.status >= 300 || generica) continue;
    falhas++;
    // O conteúdo não é gravado: pode ter dados pessoais.
    col.falhou('api-sem-autenticacao', {
      local: `GET ${caminho}`,
      evidencia: `GET ${base}${caminho} respondeu ${r.status} sem credencial (${r.bruto.length} bytes). A documentação diz que exige login.`,
    });
  }
  if (!falhas) col.passou('api-sem-autenticacao');
}

/** Caminho comum das operações, ou null se a documentação apontar para outro host. */
function prefixoDe(doc: Record<string, any>, base: string, caminhoDoc: string): string | null {
  try {
    const url = doc.swagger ? new URL(doc.basePath ?? '/', base) : new URL(doc.servers?.[0]?.url ?? '/', base + caminhoDoc);
    if (doc.swagger && doc.host && doc.host !== new URL(base).host) return null;
    if (url.hostname !== new URL(base).hostname) return null;
    return url.pathname.replace(/\/+$/, '');
  } catch {
    return '';
  }
}
