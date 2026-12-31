# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

CLI de uso interno que recebe uma URL, faz uma varredura de segurança externa e não invasiva e gera uma nota de A a F. Código, nomes, mensagens, testes, commits e documentação são em português simples.

## Comandos

Requer Node 22+, pnpm e nmap. Nuclei e subfinder são opcionais.

```bash
pnpm scan exemplo.com.br             # roda direto do código, sem build
pnpm scan doctor                     # confere nmap, Nuclei e subfinder
pnpm test                            # testes rápidos, só em 127.0.0.1 (usa o openssl do sistema)
pnpm test test/nota.test.ts          # um arquivo
pnpm test test/nota.test.ts -t "crítico"   # um teste pelo nome
pnpm test:lab                        # aceite: sobe alvos vulneráveis em Docker e desmonta no fim (usa o nmap real)
pnpm typecheck                       # inclui os testes
pnpm build                           # gera dist/, usado pelo comando `scan` instalado
```

O CI (`.github/workflows/ci.yml`) roda os mesmos passos em Linux. Não há linter. Não rode a varredura contra domínios reais para testar uma mudança: use os testes ou o laboratório. O primeiro uso contra um domínio real é do usuário.

## Arquitetura

`src/cli.ts` só monta as dependências reais (DNS, nmap, certificados, subfinder) e as passa para `varrer()` em `src/varrer.ts`, que orquestra tudo e é o melhor ponto de partida:

1. **Descoberta** (`descoberta.ts`): só quando a entrada é o domínio raiz ou `www`. Subdomínio específico varre só ele, mais o DNS do domínio.
2. **Escopo** (`escopo.ts`): classifica cada IP como `direto`, `borda` (CDN), `terceiro` ou `privado`. Só `direto` chega ao nmap; `privado` nunca recebe conexão.
3. **Portas** (`portas.ts`): uma vez por IP, não por host. Porta aberta não prova serviço acessível, por isso `rede/sondas.ts` conversa com cada protocolo, sem credenciais, inclusive por TLS com o nome de cada host daquele IP (proxies como o Traefik escolhem o destino pelo SNI).
4. **HTTP por host**: `classificar.ts` monta o `Perfil` (web, API, ambos, redireciona...) e cada `Verificacao` roda sobre ele. O Nuclei roda por último, para descartar o que as verificações próprias já acharam.
5. **Outras portas HTTP**: uma vez por IP, com o `Alvo` sendo o IP e não o host.
6. **Nota** (`nota.ts`) e **relatórios** (`relatorio/`): HTML, JSON e terminal, todos gerados do mesmo `Resultado`. Um relatório parcial é gravado ao fim de cada host, em `~/.local/share/scan-cli/relatorios`, nunca na pasta atual.

### Execução e achado são coisas separadas

Toda regra aplicada a um alvo gera uma `Execucao` (`passou`, `falhou`, `inconclusivo`, `nao_executado`, `nao_aplicavel`), registrada pelo `Coletor` (`coletor.ts`). Só `falhou` gera `Achado`. A nota usa os dois: os achados descontam pontos e as execuções definem a cobertura; abaixo de 70%, ou sem a varredura de portas, a nota é inconclusiva, salvo se houver um crítico confirmado.

O princípio do projeto é que **teste que não terminou nunca aparece como aprovado**. `executarVerificacao` marca como inconclusiva toda regra declarada em `regras` que o módulo não registrou, e `varrer.ts` rebaixa `passou` para `inconclusivo` quando o servidor começa a bloquear a varredura. Só chame `col.passou()` quando o teste de fato concluiu.

O `Alvo` define a quem o resultado pertence: `dominio` vale para todos os hosts, `ip` sem `host` vale para todos os hosts daquele IP. O `id` do achado é um hash de regra + alvo + `local`; não coloque nele nada que mude entre execuções.

### Comparação e riscos aceitos

`comparar.ts` cruza dois `Resultado` pelo `id` do achado. Um achado que sumiu só é "corrigido" se as execuções da varredura nova provarem isso; na dúvida, vai para `naoVerificados`. Regras que só registram falha (as de porta e as de painel com `servico-sem-autenticacao`) dependem de outra execução como prova: ao criar uma regra assim, trate-a em `semProva`.

`aceitos.ts` marca o achado com `aceito` em `~/.config/scan/aceitos.json`. Isso afeta só o `--fail-on` e a apresentação, nunca a nota.

## Regras de segurança da ferramenta

- **HTTP só pelo `ClienteHttp` do contexto.** Ele fixa o IP já validado no escopo, limita o ritmo por host, só segue redirecionamento dentro dos domínios autorizados e para quando é bloqueado. As outras conexões ao alvo ficam em `rede/` e na leitura do certificado em `verificacoes/tls.ts`. Conexões TLS usam `TLS_PERMISSIVO`, porque o padrão do Node recusa TLS 1.0 e 1.1 e o servidor pareceria fora do ar.
- **Somente leitura.** Nunca enviar usuário ou senha, usar uma chave encontrada, gravar dados ou gerar carga.
- **Status 200 não basta.** Muitas SPAs respondem 200 para tudo. Exija uma assinatura no conteúdo e compare com `perfil.aleatoria`, a resposta de um caminho inexistente.
- **Tudo o que vem do alvo é hostil.** Use `esc` no HTML e `limpar` no terminal, e rode processos com `rodar()`, que não usa shell. Limite as repetições nas regex aplicadas ao conteúdo do alvo. Leia HTML só com `lerHtml` (`src/html.ts`): montar a árvore de tags permite que uma página hostil trave o processo, inclusive o Ctrl+C.
- **Segredos são mascarados antes de gravar.** O `Coletor` mascara `evidencia` e `motivo`, mas não `titulo`, `local`, `impacto` e `correcao`: não coloque valores encontrados nesses campos.
- As opções de `lab` em `varrer()` liberam IP privado e trocam portas. São só para testes; a CLI nunca as preenche.

## Mudanças comuns

- **Nova verificação:** regra em `src/regras.ts` (tabela única de gravidades e textos), módulo em `src/verificacoes/` com a interface `Verificacao` e inclusão em `VERIFICACOES`, no `varrer.ts`. Se ela depender do conteúdo da resposta, inclua também em `DEPENDE_DE_CONTEUDO`. Se o Nuclei tiver um template equivalente, mapeie em `EQUIVALENTES`, no `nuclei.ts`.
- **Regras, gravidades, pesos ou versão dos templates do Nuclei:** aumente `VERSAO_REGRAS` em `src/versao.ts`, para a diferença não parecer mudança no alvo.
- **Testes:** `test/ajuda.ts` traz servidores HTTP, TCP e TLS locais, `cliente()` e `dnsFalso()`. Falha nova que dependa de um serviço real ganha um alvo em `lab/`. Os alvos `limpo` e `spa` não podem gerar achado médio ou maior.
- Imports relativos usam a extensão `.js` (ESM com NodeNext).

As decisões de projeto e o que ficou fora do escopo estão em `docs/superpowers/specs/2026-12-29-scan-cli-design.md`. A seção final lista onde a implementação se afastou do design.
