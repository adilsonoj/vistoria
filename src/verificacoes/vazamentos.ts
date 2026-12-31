import { createHash } from 'node:crypto';
import { ehHtml, lerJson } from '../classificar.js';
import type { Coletor, Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { dominioRaiz } from '../entrada.js';
import { mensagemDe } from '../erros.js';
import { lerHtml } from '../html.js';
import { acharSegredos, mascararSegredo } from '../mascara.js';
import { ErroBloqueio, type Resposta } from '../rede/http.js';
import type { RegraId } from '../regras.js';
import type { Gravidade } from '../tipos.js';

const MAX_SCRIPTS = 30;
type Deteccao = { evidencia: string; gravidade?: Gravidade; titulo?: string } | null;
interface Procura { regra: RegraId; caminhos: string[]; testar: (r: Resposta) => Deteccao }

const NOME_SEGREDO = /PASS|SECRET|TOKEN|KEY|CREDENTIAL|DATABASE_URL|MONGO|REDIS_URL|DSN|PRIVATE/;
/** Prefixos que os frameworks publicam no navegador de propósito. */
const NOME_PUBLICO = /^(VITE|NEXT_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC|EXPO_PUBLIC)_/;

function testarEnv(r: Resposta): Deteccao {
  const linhas = [...r.corpo.matchAll(/^[ \t]{0,20}(?:export[ \t]{1,5})?([A-Z][A-Z0-9_]{0,100})[ \t]{0,5}=[ \t]{0,5}(.*)$/gm)];
  if (!linhas.length || r.corpo.trimStart().startsWith('<')) return null;
  const secretas = linhas.filter(([, nome, valor]) => valor!.trim().replace(/["']/g, '') && NOME_SEGREDO.test(nome!) && !NOME_PUBLICO.test(nome!));
  const lista = linhas.slice(0, 15).map(([, nome]) => nome).join(', ');
  if (secretas.length || acharSegredos(r.corpo).some((s) => !s.publica)) return { evidencia: `Variáveis encontradas (valores omitidos): ${lista}` };
  return { gravidade: 'alto', titulo: 'Arquivo .env público', evidencia: `Nenhum segredo reconhecido. Variáveis: ${lista}` };
}

function testarBackup(r: Resposta): Deteccao {
  const inicio = r.bruto.subarray(0, 4).toString('hex');
  if (inicio === '504b0304') return { evidencia: 'O arquivo é um ZIP válido.' };
  if (inicio.startsWith('1f8b')) return { evidencia: 'O arquivo é um GZIP válido.' };
  if (!r.corpo.trimStart().startsWith('<') && /^(-- (MySQL|MariaDB|PostgreSQL|phpMyAdmin)|CREATE TABLE|INSERT INTO|SET SQL_MODE)/im.test(r.corpo)) {
    return { gravidade: 'critico', titulo: 'Cópia do banco de dados pública', evidencia: 'O arquivo contém comandos SQL de uma cópia do banco.' };
  }
  return null;
}

const PROCURAS: Procura[] = [
  { regra: 'env-exposto', caminhos: ['/.env', '/.env.local', '/.env.production', '/.env.prod', '/.env.backup', '/.env.old', '/api/.env', '/backend/.env'], testar: testarEnv },
  { regra: 'git-exposto', caminhos: ['/.git/HEAD', '/.git/config'], testar: (r) =>
    /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(r.corpo) || /^\s{0,20}\[core\]/.test(r.corpo) ? { evidencia: `Início do arquivo: ${r.corpo.trim().slice(0, 80)}` } : null },
  { regra: 'backup-exposto', caminhos: ['/backup.zip', '/backup.tar.gz', '/backup.sql', '/dump.sql', '/db.sql', '/database.sql', '/site.zip', '/www.zip', '/backup.sql.gz'], testar: testarBackup },
  { regra: 'arquivo-config-exposto', caminhos: ['/docker-compose.yml', '/docker-compose.yaml', '/compose.yaml', '/.npmrc', '/wp-config.php.bak'], testar: (r) =>
    /^services:[ \t]{0,20}\r?$/m.test(r.corpo) || /_authToken=/.test(r.corpo) || /DB_PASSWORD/.test(r.corpo) ? { evidencia: 'O conteúdo corresponde a um arquivo de configuração.' } : null },
  { regra: 'actuator-exposto', caminhos: ['/actuator/env', '/actuator/configprops', '/actuator'], testar: (r) => {
    const j = lerJson(r);
    if (j?.propertySources || j?.contexts) return { evidencia: 'O endpoint devolve a configuração da aplicação.' };
    const links = Object.keys(j?._links ?? {}).filter((l) => !/^(self|health|info)/.test(l));
    return links.length ? { gravidade: 'medio', evidencia: `Endpoints listados: ${links.join(', ')}` } : null;
  } },
  { regra: 'status-exposto', caminhos: ['/server-status', '/nginx_status', '/phpinfo.php', '/info.php'], testar: (r) =>
    /<title>Apache Status|Active connections: \d+|<title>(PHP \S+ - )?phpinfo\(\)/i.test(r.corpo) ? { evidencia: 'O conteúdo corresponde a uma página de diagnóstico.' } : null },
];

export const vazamentos: Verificacao<Contexto> = {
  nome: 'Vazamentos',
  regras: [...PROCURAS.map((p) => p.regra), 'segredo-em-js', 'chave-publica-em-js', 'source-map'],
  aplicavel: () => true,
  async executar(ctx, col) {
    for (const p of PROCURAS) await procurar(p, ctx, col);
    await scripts(ctx, col);
  },
};

async function procurar(p: Procura, { http, base, perfil }: Contexto, col: Coletor): Promise<void> {
  let achou = false;
  let erro: string | undefined;
  for (const caminho of p.caminhos) {
    let r: Resposta;
    try {
      r = await http.pedir(base + caminho, { limite: 64 * 1024 });
    } catch (e) {
      if (e instanceof ErroBloqueio) throw e;
      erro = mensagemDe(e);
      continue;
    }
    if (r.status === 429 || r.status === 503) { erro = `O servidor respondeu ${r.status}.`; continue; }
    // Muitas aplicações respondem 200 com a mesma página para qualquer caminho.
    if (r.status !== 200 || (perfil.aleatoria.status === 200 && r.corpo === perfil.aleatoria.corpo)) continue;
    const d = p.testar(r);
    if (!d) continue;
    achou = true;
    col.falhou(p.regra, { local: caminho, ...d, evidencia: `${base}${caminho} respondeu 200.\n${d.evidencia}` });
  }
  if (achou) return;
  if (erro) col.inconclusivo(p.regra, erro);
  else col.passou(p.regra);
}

async function scripts({ http, base, perfil, dominio }: Contexto, col: Coletor): Promise<void> {
  const regras = ['segredo-em-js', 'chave-publica-em-js', 'source-map'] as const;
  if (!ehHtml(perfil.raiz) || perfil.raiz.status >= 400 || perfil.tipo === 'redireciona') {
    for (const r of regras) col.naoAplicavel(r, 'Não há página web neste endereço.');
    return;
  }
  const pagina = lerHtml(perfil.raiz.corpo);
  const urls = new Set<string>();
  for (const { nome, attrs } of pagina.tags) {
    const precarga = nome === 'link' && (attrs.rel === 'modulepreload' || (attrs.rel === 'preload' && attrs.as === 'script'));
    const endereco = nome === 'script' ? attrs.src : precarga ? attrs.href : undefined;
    if (endereco === undefined) continue;
    try {
      const u = new URL(endereco, perfil.raiz.url);
      if (/^https?:$/.test(u.protocol) && dominioRaiz(u.hostname) === dominio) urls.add(u.href);
    } catch { /* endereço inválido na página */ }
  }
  const textos: { url: string; texto: string }[] = [{ url: `${base}/`, texto: pagina.scripts }];
  let erro: string | undefined;
  let mapa = false;
  for (const url of [...urls].slice(0, MAX_SCRIPTS)) {
    try {
      const r = await http.pedir(url, { seguir: true });
      if (r.status !== 200 || ehHtml(r)) continue;
      textos.push({ url, texto: r.corpo });
      const ref = /\/\/[#@] sourceMappingURL=(\S+)\s*$/.exec(r.corpo.slice(-2000))?.[1];
      if (!ref || ref.startsWith('data:') || mapa) continue;
      const alvo = new URL(ref, url);
      if (dominioRaiz(alvo.hostname) !== dominio) continue;
      const m = await http.pedir(alvo.href, { limite: 4096 });
      if (m.status === 200 && !ehHtml(m) && /"(version|mappings|sources)"\s*:/.test(m.corpo)) {
        mapa = true;
        col.falhou('source-map', { evidencia: `${alvo.href} está público.` });
      }
    } catch (e) {
      if (e instanceof ErroBloqueio) throw e;
      erro = mensagemDe(e);
    }
  }
  const usadas = new Set<string>();
  for (const { url, texto } of textos) {
    for (const s of acharSegredos(texto)) {
      const regra = s.publica ? 'chave-publica-em-js' : 'segredo-em-js';
      usadas.add(regra);
      // O nome do arquivo muda a cada publicação; o resumo da chave não.
      const local = `${s.tipo} ${createHash('sha256').update(s.valor).digest('hex').slice(0, 8)}`;
      col.falhou(regra, { local, evidencia: `${s.tipo}: ${mascararSegredo(s.valor)}\nArquivo: ${url}` });
    }
  }
  if (mapa) usadas.add('source-map');
  for (const r of regras) {
    if (usadas.has(r)) continue;
    if (erro) col.inconclusivo(r, erro);
    else col.passou(r);
  }
}
