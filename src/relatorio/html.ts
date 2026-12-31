import { dataBr } from '../aceitos.js';
import { CATEGORIAS } from '../nota.js';
import type { Categoria, NotaHost } from '../tipos.js';
import type { HostResultado, Resultado } from '../varrer.js';
import { agrupar, AVISO_ALCANCE, AVISO_REDE, limpar, naoTestados, nomeAlvoComHosts, ROTULO, ROTULO_TIPO, textoNota, type Grupo } from './texto.js';

const esc = (v: unknown) => limpar(String(v)).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`).replace(/&#60;/g, '&lt;').replace(/&#62;/g, '&gt;');
const NOMES: Record<Categoria, string> = { portas: 'Portas e painéis', vazamentos: 'Vazamentos', tls: 'HTTPS', web: 'Web', api: 'API', dns: 'DNS e e-mail' };

const PLURAL = { critico: 'críticos', alto: 'altos', medio: 'médios', baixo: 'baixos', info: 'informativos' };

const CSS = `
:root{--fundo:#f6f7f8;--papel:#fff;--texto:#1b2126;--suave:#5b6670;--linha:#dde2e6;--critico:#a3123a;--alto:#c2410c;--medio:#946200;--baixo:#1d6a96;--info:#5b6670;--bom:#1f7a4d}
@media(prefers-color-scheme:dark){:root{--fundo:#13171a;--papel:#1b2024;--texto:#e6eaed;--suave:#9aa6b0;--linha:#30383f;--critico:#ff7c9b;--alto:#ff9a62;--medio:#e6b34a;--baixo:#74bfe8;--info:#9aa6b0;--bom:#62c995}}
*{box-sizing:border-box}body{margin:0;background:var(--fundo);color:var(--texto);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 24px 80px}h1{font-size:26px;line-height:1.25;margin:0 0 4px;overflow-wrap:anywhere}h2{font-size:20px;margin:48px 0 12px}
p{margin:0 0 8px;max-width:72ch}.suave{color:var(--suave)}.topo{display:flex;gap:28px;align-items:center;flex-wrap:wrap}
.nota{font-size:64px;font-weight:700;line-height:1;min-width:88px;text-align:center}.nota small{display:block;font-size:14px;font-weight:500;color:var(--suave);margin-top:6px}.nota.sem{font-size:22px;max-width:170px}
.A,.B{color:var(--bom)}.C,.D{color:var(--medio)}.F{color:var(--critico)}
.contagem{display:flex;gap:20px;flex-wrap:wrap;margin:24px 0 0;padding:0;list-style:none}.contagem b{font-variant-numeric:tabular-nums}
.rolagem{overflow-x:auto;border:1px solid var(--linha);border-radius:8px;background:var(--papel)}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--linha);vertical-align:top}tr:last-child td{border-bottom:0}th{color:var(--suave);font-weight:500;white-space:nowrap}td.n{font-variant-numeric:tabular-nums;white-space:nowrap}
.achado{background:var(--papel);border:1px solid var(--linha);border-radius:8px;padding:18px 20px;margin:0 0 12px}.achado h3{margin:0 0 6px;font-size:17px;overflow-wrap:anywhere}
.g{font-size:13px;font-weight:600}.critico{color:var(--critico)}.alto{color:var(--alto)}.medio{color:var(--medio)}.baixo{color:var(--baixo)}.info{color:var(--info)}
details{margin-top:10px}summary{cursor:pointer;color:var(--suave)}summary:focus-visible{outline:2px solid var(--baixo);outline-offset:2px}
pre{margin:4px 0 12px;padding:10px 12px;background:var(--fundo);border-radius:6px;font:13px/1.5 ui-monospace,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.aviso{border:1px solid var(--linha);background:var(--papel);border-radius:8px;padding:14px 18px;margin-top:24px}.aviso p:last-child{margin:0}li{margin-bottom:6px;overflow-wrap:anywhere}
@media print{body{background:#fff}.achado{break-inside:avoid}}`;

export function gerarHtml(r: Resultado): string {
  const ativos = r.achados.filter((a) => !a.aceito);
  const aceitos = r.achados.filter((a) => a.aceito);
  const grupos = agrupar(ativos);
  const conta = (g: string) => ativos.filter((a) => a.gravidade === g).length;
  const faltou = naoTestados(r);
  const data = new Date(r.inicio).toLocaleString('pt-BR', { dateStyle: 'long', timeStyle: 'short' });
  const f = r.ferramenta;
  return `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer"><title>Segurança de ${esc(r.entrada.host)}</title><style>${CSS}</style></head><body><main>
<header class="topo">${blocoNota(r)}<div><h1>${esc(r.entrada.host)}</h1>
<p class="suave">${esc(data)}, ${r.hosts.length} ${r.hosts.length === 1 ? 'endereço' : 'endereços'}${r.rapido ? ', modo rápido' : ''}</p>
${r.nota.piorHost && r.hosts.length > 1 ? `<p>A nota é a do endereço em pior situação: ${esc(r.nota.piorHost)}.</p>` : ''}
${r.nota.hostsInconclusivos && !r.nota.inconclusiva ? `<p>Resultado parcial: ${r.nota.hostsInconclusivos} ${r.nota.hostsInconclusivos === 1 ? 'endereço' : 'endereços'} sem resultado conclusivo.</p>` : ''}</div></header>
<ul class="contagem">${(['critico', 'alto', 'medio', 'baixo', 'info'] as const).map((g) => `<li><b class="${g}">${conta(g)}</b> ${conta(g) === 1 ? ROTULO[g].toLowerCase() : PLURAL[g]}</li>`).join('')}</ul>
${r.completo ? '' : '<div class="aviso"><p><strong>A varredura foi interrompida.</strong> O resultado está incompleto.</p></div>'}
<h2>Endereços</h2><div class="rolagem"><table><thead><tr><th>Endereço</th><th>Nota</th><th>Testado</th><th>Tipo</th><th>IP</th><th>Portas abertas</th>${CATEGORIAS.map((c) => `<th>${NOMES[c]}</th>`).join('')}</tr></thead><tbody>
${[...r.hosts].sort((a, b) => (a.nota.valor ?? 101) - (b.nota.valor ?? 101)).map(linhaHost).join('\n')}</tbody></table></div>
<h2>O que corrigir</h2>${grupos.length ? grupos.map((g) => cartao(g, r)).join('\n') : '<p>Nenhum achado.</p>'}
${aceitos.length ? `<h2>Riscos aceitos</h2><p>Continuam valendo para a nota, mas não acionam o --fail-on.</p><ul>${aceitos.map((a) => `<li><strong>${esc(a.titulo)}</strong> (${ROTULO[a.gravidade].toLowerCase()}) em ${esc(nomeAlvoComHosts(a.alvo, r))}. Motivo: ${esc(a.aceito!.motivo)}. Vale até ${esc(dataBr(a.aceito!.ate))}. <span class="suave">Id ${esc(a.id)}</span></li>`).join('')}</ul>` : ''}
${faltou.length ? `<h2>Não testado</h2><p>Estes testes não terminaram. Não significa que está tudo certo.</p><ul>${faltou.map((x) => `<li><strong>${esc(x.motivo)}</strong> ${esc(x.teste)}. <span class="suave">${esc(x.alvos.join(', '))}</span></li>`).join('')}</ul>` : ''}
${r.avisos.length ? `<h2>Avisos</h2><ul>${r.avisos.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : ''}
<div class="aviso"><p>${AVISO_ALCANCE}</p><p>${AVISO_REDE}</p></div>
<p class="suave" style="margin-top:24px;font-size:14px">scan-cli ${esc(f.versao)}, regras ${esc(f.regras)}, nmap ${esc(f.nmap ?? 'não instalado')}, Nuclei ${esc(f.nuclei ?? 'não instalado')}${f.templates ? `, testes ${esc(f.templates)}` : ''}</p>
</main></body></html>`;
}

function blocoNota({ nota }: Resultado): string {
  return nota.letra ? `<div class="nota ${nota.letra}">${nota.letra}<small>${nota.valor} de 100</small></div>` : '<div class="nota sem">Nota inconclusiva</div>';
}

function linhaHost(h: HostResultado): string {
  const celula = (n: NotaHost, c: Categoria) => {
    const x = n.categorias[c];
    return `<td class="n">${!x.aplicavel ? '<span class="suave">Não se aplica</span>' : x.nota === null ? 'Não testado' : x.nota}</td>`;
  };
  const ips = h.ips.map((i) => esc(i.ip) + (i.provedor ? ` <span class="suave">(${esc(i.provedor)})</span>` : i.tipo === 'privado' ? ' <span class="suave">(rede interna)</span>' : '')).join('<br>');
  return `<tr><td>${esc(h.host)}${h.nota.motivo ? `<br><span class="suave">${esc(h.nota.motivo)}</span>` : ''}</td><td class="n ${h.nota.letra ?? ''}"><strong>${esc(textoNota(h.nota))}</strong></td>
<td class="n">${Math.round(h.nota.cobertura * 100)}%</td><td>${ROTULO_TIPO[h.tipo]}${h.redirecionaPara ? ` para ${esc(h.redirecionaPara)}` : ''}</td><td>${ips || 'Sem IP'}</td>
<td>${h.portas.join(', ') || (h.ips.some((i) => i.tipo === 'direto') ? 'Nenhuma encontrada' : 'Não verificadas')}</td>${CATEGORIAS.map((c) => celula(h.nota, c)).join('')}</tr>`;
}

function cartao({ modelo: a, itens }: Grupo, r: Resultado): string {
  const confianca = a.confianca === 'alta' ? '' : `, confiança ${a.confianca === 'media' ? 'média' : 'baixa'}`;
  return `<article class="achado"><div class="g ${a.gravidade}">${ROTULO[a.gravidade]}${confianca}</div><h3>${esc(a.titulo)}</h3>
<p>${esc(a.impacto)}</p><p><strong>Como corrigir:</strong> ${esc(a.correcao)}</p>
<details${itens.length <= 3 ? ' open' : ''}><summary>${itens.length === 1 ? 'Onde foi encontrado' : `Onde foi encontrado (${itens.length})`}</summary>
${itens.map((i) => `<p><strong>${esc(nomeAlvoComHosts(i.alvo, r))}</strong> <span class="suave">Id ${esc(i.id)}</span></p><pre>${esc(i.evidencia)}</pre>`).join('')}</details></article>`;
}
