#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { Command, CommanderError, Option } from 'commander';
import { garantirAutorizacao } from './autorizacao.js';
import { codigoSaida } from './codigo.js';
import { buscarCertificados, rodarSubfinder } from './descoberta.js';
import { doctor, lerVersoes } from './doctor.js';
import { lerEntrada } from './entrada.js';
import { ErroAutorizacao, mensagemDe } from './erros.js';
import { nmapReal } from './portas.js';
import { criarDns } from './rede/dns.js';
import { criarGravador } from './relatorio/gravar.js';
import { resumoTerminal } from './relatorio/terminal.js';
import { limpar } from './relatorio/texto.js';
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

interface Flags { rapido?: boolean; failOn?: Gravidade; autorizo?: boolean }

async function executar(url: string, f: Flags): Promise<number> {
  const entrada = lerEntrada(url);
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
  const gravador = criarGravador(entrada.host, new Date());
  const r = await varrer(entrada, {
    rapido: f.rapido ?? false, autorizados, dns: criarDns(), certificados: (d, o) => buscarCertificados(d, { ...o, sinal: ac.signal }),
    subfinder: (d) => rodarSubfinder(d, ac.signal), nmap: nmapReal, versoes, sinal: ac.signal,
    aoProgredir: progresso, aoParcial: (p) => { gravador.gravar(p); },
  });
  const arquivos = gravador.gravar(r);
  process.stdout.write(`${resumoTerminal(r, process.stdout.isTTY ?? false)}\n\nRelatório: ${arquivos.html}\nDados:     ${arquivos.json}\n`);
  return sinais ? 130 : codigoSaida(r, f.failOn);
}

const programa = new Command('scan')
  .description('Verifica de fora a segurança de um site ou API, sem testes invasivos.')
  .version(VERSAO)
  .argument('<url>', 'endereço a verificar; o domínio raiz inclui os subdomínios')
  .option('--rapido', 'testa só as portas mais comuns')
  .addOption(new Option('--fail-on <gravidade>', 'sai com código 1 se houver achado deste nível ou maior').choices(['critico', 'alto', 'medio', 'baixo']))
  .option('--autorizo', 'confirma que você é responsável pelo domínio, sem perguntar')
  .addHelpText('after', `
Exemplos:
  scan exemplo.com.br              domínio e subdomínios
  scan https://api.exemplo.com.br  só este endereço

Códigos de saída:
  0 concluída   1 achado no nível de --fail-on   2 erro   3 domínio não autorizado
  4 com --fail-on: nada no nível, mas o resultado não foi conclusivo   130 interrompida

Para achar subdomínios, o nome do domínio é enviado a serviços públicos: crt.sh,
Cert Spotter e, se instalado, as fontes do subfinder. Os relatórios ficam em ./relatorios.`)
  .configureOutput({ writeErr: (t) => process.stderr.write(t.replace(/^error: /, 'Erro: ')) })
  .exitOverride()
  .action(async (url: string, f: Flags) => { process.exitCode = await executar(url, f); });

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
