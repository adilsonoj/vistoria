import type { Coletor, Verificacao } from '../coletor.js';
import type { ContextoHost } from '../contexto.js';
import { mensagemDe } from '../erros.js';
import type { Dns } from '../rede/dns.js';
import type { RegraId } from '../regras.js';

const SELETORES_DKIM = ['google', 'default', 'selector1', 'selector2', 'k1', 's1', 's2', 'mail', 'dkim', 'resend', 'zoho', 'brevo', 'mandrill', 'hostingermail1'];

async function testar(regra: RegraId, col: Coletor, f: () => Promise<void>): Promise<void> {
  try { await f(); } catch (e) { col.inconclusivo(regra, mensagemDe(e)); }
}

/** SPF, DMARC, DKIM, CAA e DNSSEC do domínio raiz. */
export const dnsDoDominio: Verificacao<{ dominio: string; dns: Dns }> = {
  nome: 'DNS e e-mail',
  regras: ['spf-ausente', 'dmarc-ausente', 'dkim-nao-encontrado', 'caa-ausente', 'dnssec-ausente'],
  aplicavel: () => true,
  async executar({ dominio, dns }, col) {
    await testar('spf-ausente', col, async () => {
      const spf = (await dns.txt(dominio)).filter((t) => /^v=spf1(\s|$)/i.test(t));
      if (!spf.length) col.falhou('spf-ausente', { titulo: 'SPF ausente', evidencia: `Não há registro v=spf1 em ${dominio}.` });
      else if (spf.length > 1) col.falhou('spf-ausente', { titulo: 'Mais de um SPF', evidencia: `Com mais de um registro, o SPF é ignorado:\n${spf.join('\n')}` });
      else if (/(\s|\+)all\b/i.test(spf[0]!.replace(/[~?-]all/gi, '')) || /\?all/i.test(spf[0]!)) col.falhou('spf-ausente', { titulo: 'SPF permissivo', evidencia: spf[0]! });
      else col.passou('spf-ausente');
    });
    await testar('dmarc-ausente', col, async () => {
      const dmarc = (await dns.txt(`_dmarc.${dominio}`)).find((t) => /^v=DMARC1/i.test(t));
      if (!dmarc) col.falhou('dmarc-ausente', { evidencia: `Não há registro em _dmarc.${dominio}.` });
      else if (/\bp\s*=\s*none/i.test(dmarc)) {
        col.falhou('dmarc-ausente', { gravidade: 'baixo', titulo: 'DMARC só monitora', impacto: 'E-mails falsos são registrados, mas não bloqueados.', correcao: 'Depois de revisar os relatórios, avance para p=quarantine ou p=reject.', evidencia: dmarc });
      } else col.passou('dmarc-ausente');
    });
    await testar('dkim-nao-encontrado', col, async () => {
      const r = await Promise.all(SELETORES_DKIM.map((s) => dns.txt(`${s}._domainkey.${dominio}`)));
      if (r.flat().some((t) => /\bp=/.test(t))) col.passou('dkim-nao-encontrado');
      else col.falhou('dkim-nao-encontrado', { evidencia: `Nomes testados: ${SELETORES_DKIM.join(', ')}.` });
    });
    await testar('caa-ausente', col, async () => {
      if ((await dns.caa(dominio)).length) col.passou('caa-ausente');
      else col.falhou('caa-ausente', { evidencia: `Não há registro CAA em ${dominio}.` });
    });
    await testar('dnssec-ausente', col, async () => {
      const ds = await dns.temDs(dominio);
      if (ds === null) col.inconclusivo('dnssec-ausente', 'Não foi possível consultar o registro DS.');
      else if (ds) col.passou('dnssec-ausente');
      else col.falhou('dnssec-ausente', { evidencia: `Não há registro DS para ${dominio}.` });
    });
  },
};

const PAGINAS_ORFAS = /There isn't a GitHub Pages site here|<Code>NoSuchBucket<\/Code>|No such app|DEPLOYMENT_NOT_FOUND|Not Found - Request ID:|Fastly error: unknown domain|Sorry, this shop is currently unavailable|project not found|The specified bucket does not exist/i;

/** Problemas do registro do próprio host. */
export const dnsDoHost: Verificacao<ContextoHost> = {
  nome: 'DNS do host',
  regras: ['cname-orfao', 'ip-privado-no-dns'],
  aplicavel: () => true,
  async executar({ dns, cnames, ips, corpoRaiz }, col) {
    const privados = ips.filter((i) => i.tipo === 'privado');
    if (privados.length) col.falhou('ip-privado-no-dns', { evidencia: `Aponta para ${privados.map((i) => i.ip).join(', ')}.` });
    else col.passou('ip-privado-no-dns');

    const destino = cnames.at(-1);
    if (!destino) col.naoAplicavel('cname-orfao', 'O host não usa CNAME.');
    else if (!(await dns.existe(destino))) col.falhou('cname-orfao', { evidencia: `O CNAME aponta para ${destino}, que não existe no DNS.` });
    else if (corpoRaiz && PAGINAS_ORFAS.test(corpoRaiz)) col.falhou('cname-orfao', { evidencia: `O CNAME aponta para ${destino}, e a plataforma responde que não há site nesse endereço.` });
    else col.passou('cname-orfao');
  },
};
