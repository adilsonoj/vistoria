import tls from 'node:tls';
import type { Verificacao } from '../coletor.js';
import type { Contexto } from '../contexto.js';
import { destinoDe } from '../rede/http.js';

const DIAS_ALERTA = 21;
const CIFRA_FRACA = /RC4|3DES|_DES_|NULL|EXPORT|_anon_|_MD5$|IDEA|_SEED_/;

const MOTIVOS: Record<string, string> = {
  CERT_HAS_EXPIRED: 'O certificado está vencido.',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'O certificado é autoassinado.',
  SELF_SIGNED_CERT_IN_CHAIN: 'A cadeia usa um certificado autoassinado.',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'Faltam certificados intermediários ou o emissor não é reconhecido.',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'O emissor do certificado não é reconhecido.',
  ERR_TLS_CERT_ALTNAME_INVALID: 'O certificado foi emitido para outro endereço.',
  CERT_NOT_YET_VALID: 'O certificado ainda não é válido.',
};

export const tlsHttps: Verificacao<Contexto> = {
  nome: 'TLS',
  regras: ['certificado-invalido', 'certificado-vencendo', 'hsts-ausente', 'http-sem-redirecionamento', 'tls-antigo', 'cifra-fraca'],
  aplicavel: () => true,
  async executar(ctx, col) {
    if (ctx.esquema === 'http') {
      for (const r of ['certificado-invalido', 'certificado-vencendo', 'hsts-ausente', 'tls-antigo', 'cifra-fraca'] as const) col.naoAplicavel(r, 'A porta não usa HTTPS.');
      const { raiz } = ctx.perfil;
      const paraHttps = raiz.url.startsWith('https:') || destinoDe(raiz, raiz.url)?.protocol === 'https:';
      if (paraHttps) col.passou('http-sem-redirecionamento');
      else col.falhou('http-sem-redirecionamento', { evidencia: `${ctx.base}/ respondeu ${raiz.status} sem usar HTTPS.` });
      return;
    }

    const cert = await lerCertificado(ctx);
    if (cert.erro) col.falhou('certificado-invalido', { evidencia: MOTIVOS[cert.erro] ?? `Validação recusada: ${cert.erro}.` });
    else col.passou('certificado-invalido');
    const dias = Math.floor((cert.validoAte.getTime() - Date.now()) / 86_400_000);
    if (dias >= 0 && dias < DIAS_ALERTA) col.falhou('certificado-vencendo', { evidencia: `Vence em ${dias} dia(s), em ${cert.validoAte.toLocaleDateString('pt-BR')}.` });
    else col.passou('certificado-vencendo');

    // Quem redireciona para outro host ainda precisa de HSTS; por isso usa a resposta do próprio host.
    const propria = await ctx.http.pedir(`${ctx.base}/`);
    const maxAge = Number(/max-age\s*=\s*"?(\d+)/i.exec(String(propria.headers['strict-transport-security'] ?? ''))?.[1] ?? 0);
    if (maxAge > 0) col.passou('hsts-ausente');
    else col.falhou('hsts-ausente', { evidencia: 'A resposta HTTPS não traz Strict-Transport-Security.' });

    await redirecionamento(ctx, col);
    await cifras(ctx, col);
  },
};

async function redirecionamento({ host, http, porta80 = 80 }: Contexto, col: Parameters<typeof tlsHttps.executar>[1]): Promise<void> {
  let r;
  try {
    r = await http.pedir(`http://${host}:${porta80}/`, { seguir: true });
  } catch {
    col.passou('http-sem-redirecionamento'); // Sem HTTP não há o que redirecionar.
    return;
  }
  const seguro = r.url.startsWith('https:') || destinoDe(r, r.url)?.protocol === 'https:';
  if (seguro || r.status >= 400) col.passou('http-sem-redirecionamento');
  else col.falhou('http-sem-redirecionamento', { evidencia: `http://${host}/ respondeu ${r.status} sem levar para HTTPS.` });
}

async function cifras({ nmap, ip, porta, host }: Contexto, col: Parameters<typeof tlsHttps.executar>[1]): Promise<void> {
  const r = await nmap(['-sT', '-Pn', '-n', ...(ip.includes(':') ? ['-6'] : []), '-p', String(porta), '--script', 'ssl-enum-ciphers', '--script-args', `tls.servername=${host}`, '-oX', '-', ip], 180_000);
  const lidas = lerCifras(r.saida);
  if (!lidas) {
    for (const regra of ['tls-antigo', 'cifra-fraca'] as const) {
      if (r.fim === 'ausente') col.naoExecutado(regra, 'O nmap não está instalado.');
      else col.inconclusivo(regra, 'O nmap não conseguiu listar as cifras.');
    }
    return;
  }
  const antigas = Object.keys(lidas).filter((v) => /^(SSLv|TLSv1\.[01]$)/.test(v));
  if (antigas.length) col.falhou('tls-antigo', { evidencia: `Versões aceitas: ${antigas.join(', ')}.` });
  else col.passou('tls-antigo');
  const fracas = [...new Set(Object.values(lidas).flat().filter((c) => CIFRA_FRACA.test(c)))];
  if (fracas.length) col.falhou('cifra-fraca', { evidencia: fracas.join('\n') });
  else col.passou('cifra-fraca');
}

/** Cifras por versão de TLS, ou null se o nmap não trouxe resultado. */
export function lerCifras(xml: string): Record<string, string[]> | null {
  const partes = xml.split(/<table key="((?:SSLv|TLSv)[\d.]+)">/);
  if (partes.length < 3) return null;
  const r: Record<string, string[]> = {};
  for (let i = 1; i < partes.length; i += 2) r[partes[i]!] = [...partes[i + 1]!.matchAll(/<elem key="name">([^<]+)<\/elem>/g)].map((m) => m[1]!);
  return r;
}

function lerCertificado({ ip, porta, host, ca, sinal }: Contexto): Promise<{ erro?: string; validoAte: Date }> {
  return new Promise((resolve, reject) => {
    const s = tls.connect({
      host: ip, port: porta, servername: host, rejectUnauthorized: false, ...(sinal && { signal: sinal }),
      ...(ca && { ca: [...tls.rootCertificates, ca] }),
    });
    const t = setTimeout(() => s.destroy(new Error('Tempo esgotado ao ler o certificado.')), 10_000);
    s.once('secureConnect', () => {
      clearTimeout(t);
      const erro = s.authorized ? undefined : String((s.authorizationError as unknown as { code?: string })?.code ?? s.authorizationError);
      resolve({ ...(erro && { erro }), validoAte: new Date(s.getPeerCertificate().valid_to) });
      s.destroy();
    });
    s.once('error', (e) => { clearTimeout(t); reject(e); });
  });
}
