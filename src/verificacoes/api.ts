import { randomBytes } from 'node:crypto';
import { ehHtml } from '../classificar.js';
import type { Coletor, Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';

const MAX_OPERACOES = 30;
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
  regras: ['openapi-publico', 'graphql-introspeccao', 'cors-permissivo', 'stack-trace', 'limite-nao-observado', 'api-sem-autenticacao'],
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

    const c = await http.pedir(perfil.raiz.url, { headers: { origin: ORIGEM_TESTE } });
    if (c.headers['access-control-allow-origin'] === ORIGEM_TESTE) {
      const comCookies = c.headers['access-control-allow-credentials'] === 'true';
      col.falhou('cors-permissivo', {
        gravidade: comCookies ? 'alto' : 'baixo',
        ...(comCookies && { titulo: 'CORS aceita qualquer origem com credenciais', impacto: 'Um site malicioso pode ler dados do usuário logado.' }),
        evidencia: `Origem enviada: ${ORIGEM_TESTE}\nO servidor aceitou essa origem${comCookies ? ' com credenciais' : ', sem credenciais'}.`,
      });
    } else col.passou('cors-permissivo');

    // O "%ff" é um caminho inválido comum, que revela frameworks em modo de desenvolvimento.
    const invalida = await http.pedir(`${base}/scan-${randomBytes(4).toString('hex')}%ff`);
    const comStack = [perfil.aleatoria, invalida, perfil.raiz].find((r) => r.status >= 400 && acharStack(r.corpo));
    if (comStack) col.falhou('stack-trace', { evidencia: `Resposta ${comStack.status}: ${acharStack(comStack.corpo)!.slice(0, 200)}` });
    else col.passou('stack-trace');

    const comLimite = [perfil.raiz, perfil.aleatoria, c].some((r) => Object.keys(r.headers).some((n) => /^(x-)?ratelimit|^x-rate-limit/.test(n)));
    if (comLimite) col.passou('limite-nao-observado');
    else col.falhou('limite-nao-observado', { evidencia: 'Nenhum header de limite nas respostas normais.' });

    await operacoes(ctx, col);
  },
};

async function operacoes({ perfil, http, base }: Contexto, col: Coletor): Promise<void> {
  const doc = perfil.openapi?.doc;
  if (!doc) { col.naoAplicavel('api-sem-autenticacao', 'Não há documentação pública legível para conferir.'); return; }
  const exige = (s: unknown) => Array.isArray(s) && s.length > 0 && s.every((x) => x && Object.keys(x).length > 0);
  const prefixo = prefixoDe(doc, base, perfil.openapi!.caminho);
  if (prefixo === null) { col.naoAplicavel('api-sem-autenticacao', 'A documentação aponta para outro servidor.'); return; }

  const alvos = Object.entries(doc.paths as Record<string, any>).filter(([caminho, item]) => {
    const op = item?.get;
    const params = [...(item?.parameters ?? []), ...(op?.parameters ?? [])];
    return op && exige(op.security ?? doc.security) && !caminho.includes('{') && !PARECE_ACAO.test(`${caminho} ${op.operationId ?? ''}`)
      && !params.some((p: any) => p?.required || p?.$ref);
  }).slice(0, MAX_OPERACOES);
  if (!alvos.length) { col.naoAplicavel('api-sem-autenticacao', 'A documentação não lista consultas simples que exijam login.'); return; }

  let falhas = 0;
  for (const [caminho] of alvos) {
    const r = await http.pedir(base + prefixo + caminho, { limite: 64 * 1024 });
    const generica = r.corpo === perfil.aleatoria.corpo || ehHtml(r);
    if (r.status < 200 || r.status >= 300 || generica) continue;
    falhas++;
    // O conteúdo não é gravado: pode ter dados pessoais.
    col.falhou('api-sem-autenticacao', {
      local: `GET ${prefixo}${caminho}`,
      evidencia: `GET ${base}${prefixo}${caminho} respondeu ${r.status} sem credencial (${r.bruto.length} bytes). A documentação diz que exige login.`,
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
