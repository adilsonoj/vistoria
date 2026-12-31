#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { Command, CommanderError, Option } from 'commander';
import { aceitar, dataBr, lerAceitos, revogar } from './aceitos.js';
import { garantirAutorizacao } from './autorizacao.js';
import { codigoSaida } from './codigo.js';
import { comparar } from './comparar.js';
import { buscarCertificados, rodarSubfinder } from './descoberta.js';
import { doctor, lerVersoes } from './doctor.js';
import { lerEntrada } from './entrada.js';
import { ErroAutorizacao, ErroUso, mensagemDe } from './erros.js';
import { nmapReal } from './portas.js';
import { PASTA_RELATORIOS } from './pastas.js';
import { criarDns } from './rede/dns.js';
import { textoComparacao } from './relatorio/comparacao.js';
import { criarGravador } from './relatorio/gravar.js';
import { acharAchado, lerRelatorio, relatoriosDe } from './relatorio/ler.js';
import { resumoTerminal } from './relatorio/terminal.js';
import { limpar, ROTULO } from './relatorio/texto.js';
import type { Gravidade } from './tipos.js';
import { varrer } from './varrer.js';
import { VERSAO } from './versao.js';

const progresso = (t: string) => process.stderr.write(`${limpar(t)}\n`);

async function perguntar(texto: string): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return /^s(im)?$/i.test((await rl.question(`${texto} (s/N) `)).trim());
  } finally {
    rl.close();
  }
}

interface Flags { rapido?: boolean; failOn?: Gravidade; autorizo?: boolean; saida?: string }

async function executar(url: string, f: Flags): Promise<number> {
  const entrada = lerEntrada(url);
  const aceitos = lerAceitos();
  const autorizados = await garantirAutorizacao({
    dominio: entrada.dominio, ...(f.autorizo && { autorizo: true }), ...(process.stdin.isTTY && { perguntar }),
  });

  const ac = new AbortController();
  let sinais = 0;
  const parar = () => {
    if (++sinais > 1) process.exit(130);
    progresso('Interrompendo e gravando o que já foi feito. Ctrl+C de novo sai sem esperar.');
    ac.abort();
  };
  process.on('SIGINT', parar).on('SIGTERM', parar);

  const { subfinder: _s, ...versoes } = await lerVersoes();
  const gravador = criarGravador(entrada.host, new Date(), f.saida);
  const r = await varrer(entrada, {
    rapido: f.rapido ?? false, autorizados, aceitos, dns: criarDns(), certificados: (d, o) => buscarCertificados(d, { ...o, sinal: ac.signal }),
    subfinder: (d) => rodarSubfinder(d, ac.signal), nmap: nmapReal, versoes, sinal: ac.signal,
    aoProgredir: progresso, aoParcial: (p) => { gravador.gravar(p); },
  });
  const arquivos = gravador.gravar(r);
  process.stdout.write(`${resumoTerminal(r, process.stdout.isTTY ?? false)}\n\nRelatório: ${arquivos.html}\nDados:     ${arquivos.json}\n`);
  return sinais ? 130 : codigoSaida(r, f.failOn);
}

const escrever = (t: string) => process.stdout.write(`${t}\n`);

function mostrarComparacao(alvo: string, depois: string | undefined, base: string): void {
  let arquivos = [alvo, depois];
  if (depois === undefined) {
    const { host } = lerEntrada(alvo);
    arquivos = relatoriosDe(host, base).slice(0, 2);
    if (arquivos.length < 2) throw new ErroUso(`É preciso ter dois relatórios de ${host} em ${base}.`);
  }
  const [a, b] = arquivos.map((f) => lerRelatorio(f!)).sort((x, y) => x.inicio.localeCompare(y.inicio));
  escrever(textoComparacao(comparar(a!, b!)));
}

const programa = new Command('scan')
  // Sem isto, o comando principal ficaria com opções como --saida escritas depois de um subcomando.
  .enablePositionalOptions()
  .description('Verifica de fora a segurança de um site ou API, sem testes invasivos.')
  .version(VERSAO)
  .argument('<url>', 'endereço a verificar; o domínio raiz inclui os subdomínios')
  .option('--rapido', 'testa só as portas mais comuns')
  .addOption(new Option('--fail-on <gravidade>', 'sai com código 1 se houver achado deste nível ou maior').choices(['critico', 'alto', 'medio', 'baixo']))
  .option('--saida <pasta>', 'pasta dos relatórios', PASTA_RELATORIOS)
  .option('--autorizo', 'confirma que você é responsável pelo domínio, sem perguntar')
  .addHelpText('after', `
Exemplos:
  scan exemplo.com.br              domínio e subdomínios
  scan https://api.exemplo.com.br  só este endereço
  scan comparar exemplo.com.br     o que mudou entre as duas últimas varreduras

Códigos de saída:
  0 concluída   1 achado no nível de --fail-on   2 erro   3 domínio não autorizado
  4 com --fail-on: nada no nível, mas o resultado não foi conclusivo   130 interrompida

Para achar subdomínios, o nome do domínio é enviado a serviços públicos: crt.sh,
Cert Spotter e, se instalado, as fontes do subfinder.`)
  .configureOutput({ writeErr: (t) => process.stderr.write(t.replace(/^error: /, 'Erro: ')) })
  .exitOverride()
  .action(async (url: string, f: Flags) => { process.exitCode = await executar(url, f); });

programa.command('comparar').description('mostra o que mudou entre duas varreduras')
  .argument('<endereço>', 'compara os dois últimos relatórios dele, ou informe um arquivo relatorio.json')
  .argument('[arquivo]', 'segundo arquivo relatorio.json')
  .option('--saida <pasta>', 'pasta dos relatórios', PASTA_RELATORIOS)
  .action((alvo: string, depois: string | undefined, f: { saida: string }) => mostrarComparacao(alvo, depois, f.saida));

programa.command('aceitar').description('aceita um risco: ele continua no relatório, mas não aciona o --fail-on')
  .argument('<id>', 'id do achado, mostrado no relatório')
  .requiredOption('--motivo <texto>', 'por que o risco foi aceito')
  .option('--ate <data>', 'validade, como AAAA-MM-DD; padrão de 90 dias e máximo de um ano')
  .option('--saida <pasta>', 'pasta dos relatórios', PASTA_RELATORIOS)
  .action((id: string, f: { motivo: string; ate?: string; saida: string }) => {
    const achado = acharAchado(id, f.saida);
    if (!achado) throw new ErroUso(`Nenhum relatório em ${f.saida} tem o achado ${id}.`);
    const a = aceitar({ achado, motivo: f.motivo, ate: f.ate });
    escrever(`Risco aceito até ${dataBr(a.ate)}: ${limpar(a.titulo)} em ${a.alvo}.`);
  });

programa.command('aceitos').description('lista os riscos aceitos').action(() => {
  const lista = lerAceitos();
  if (!lista.length) escrever('Nenhum risco aceito.');
  for (const a of lista) escrever(`${a.id}  ${ROTULO[a.gravidade]}, até ${dataBr(a.ate)}: ${limpar(a.titulo)} em ${a.alvo}\n                  Motivo: ${limpar(a.motivo)}`);
});

programa.command('revogar').description('desfaz o aceite de um risco').argument('<id>', 'id do achado')
  .action((id: string) => {
    if (!revogar(id)) throw new ErroUso(`O risco ${id} não estava aceito.`);
    escrever('Aceite desfeito. O achado volta a acionar o --fail-on.');
  });

programa.command('doctor').description('confere as ferramentas externas')
  .action(async () => { process.exitCode = (await doctor((t) => process.stdout.write(`${t}\n`))) ? 0 : 2; });

try {
  await programa.parseAsync();
} catch (e) {
  if (e instanceof CommanderError) process.exitCode = e.exitCode === 0 ? 0 : 2;
  else {
    process.stderr.write(`Erro: ${limpar(mensagemDe(e))}\n`);
    process.exitCode = e instanceof ErroAutorizacao ? 3 : 2;
  }
}
