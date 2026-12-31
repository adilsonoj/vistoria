# scan: varredura de segurança por URL (design)

Data: 2026-12-29
Status: aprovado e implementado

Marcação: **[pedido]** é decisão do usuário. **[proposta]** é escolha de quem escreveu o documento e pode ser alterada.

## Intenção

Uma CLI de uso interno que recebe somente uma URL e faz uma varredura externa completa. O objetivo é achar e corrigir falhas de configuração nos serviços do usuário e nos dos times de dev e infra.

    scan https://api.exemplo.com.br

## Objetivos

- [pedido] CLI, com a URL como única entrada obrigatória.
- [pedido] Identificar se o alvo é web, API ou ambos.
- [pedido] Mostrar o que está exposto, incluindo portas.
- [pedido] Gerar uma nota de qualidade.
- [proposta] Cada achado traz evidência, grau de confiança e correção, em português simples.
- [proposta] Teste que não rodou aparece como tal, nunca como aprovado.

## Fora do escopo da primeira versão

- Leitura de docker-compose e Traefik. Foi oferecida e o usuário optou por só URL.
- Painel web, agendamento e multi-tenant.
- Exploração, força bruta, login com senha padrão, fuzzing e teste de carga.
- Testes autenticados. O relatório avisa que não cobre falhas de lógica e autorização.
- Comando de comparação entre execuções e cruzamento de versões com CVEs (segunda fase).

## O que seria um fracasso

- Derrubar ou alterar um serviço.
- Dar nota alta quando boa parte dos testes foi bloqueada.
- Encher o relatório de falsos positivos.
- O relatório virar um vazamento, com senhas encontradas em texto puro.
- Varrer infraestrutura de terceiros.

## Abordagens consideradas

| Abordagem | Troca |
|---|---|
| A. Varredura externa por URL (**escolhida pelo usuário**) | Mostra a exposição real com uso simples, mas não aponta o arquivo que causou a falha |
| B. Leitura da configuração | Aponta arquivo e linha, mas não vê firewall nem o que está no ar |
| C. As duas cruzadas | Mais completa, mas exige mais do que a URL |

O formato dos achados deve permitir acrescentar uma causa vinda da configuração no futuro, sem construir nada disso agora.

## Uso

    scan <url>                  varredura completa
    scan <url> --rapido         só as portas mais comuns
    scan <url> --fail-on alto   sai com código 1 se houver achado dessa gravidade ou maior
    scan <url> --autorizo       grava a autorização sem perguntar (para uso sem terminal)
    scan doctor                 confere as ferramentas externas

A URL pode vir sem esquema (`exemplo.com.br`). Caminho e query são ignorados, exceto o caminho base, que também é testado na classificação e na busca de documentação de API.

### O que a URL abrange [proposta]

- **Domínio raiz ou `www`:** descobre os subdomínios e varre todos.
- **Subdomínio específico:** varre só aquele host, mais DNS e e-mail do domínio raiz.
- O domínio raiz é calculado pela Public Suffix List, para tratar `.com.br` corretamente.

### Autorização [proposta]

Na primeira varredura de um domínio raiz, a CLI pergunta: "Você é responsável por exemplo.com.br e autoriza a varredura?". A resposta fica em `~/.config/scan/autorizados.json` e a pergunta não se repete. Sem terminal interativo e sem autorização gravada, sai com código 3. É uma proteção contra engano, não um controle de acesso.

## Fluxo

1. **Entrada:** normaliza a URL e confere a autorização.
2. **Descoberta:** crt.sh, subfinder, se instalado, e uma lista curta de nomes comuns via DNS. Detecta DNS wildcard para não inventar hosts.
3. **Escopo:** resolve A e AAAA e classifica cada IP:
   - `borda`: faixas publicadas de CDN (Cloudflare, CloudFront, Fastly) ou CNAME de plataforma gerenciada (Vercel, Netlify, GitHub Pages etc.). Faz os testes HTTP, TLS e DNS, mas **não** varre portas.
   - `privado`: IP interno. Não se conecta, mas registra um achado baixo de DNS público apontando para rede interna.
   - `terceiro`: o CNAME termina em um domínio raiz fora dos autorizados (help desk, hospedagem, balanceador gerenciado). Mesmo tratamento de `borda`, sem varredura de portas.
   - `direto`: registro A/AAAA próprio, ou CNAME dentro de domínio autorizado, fora das faixas de borda. Faz todos os testes.

   A regra vale também para o host passado na URL. Limite conhecido: um registro A apontado direto para um terceiro fora das listas é tratado como `direto`. Por isso a CLI mostra a lista de IPs e a classificação antes de iniciar as portas, e Ctrl+C cancela.
4. **Portas:** por IP único, não por host.
5. **Classificação:** web, API, ambos ou sem HTTP, por host e porta HTTP.
6. **Verificações:** conforme a classificação.
7. **Nota e relatório.**

## Verificações

### Portas
- `nmap -sT -Pn` em duas etapas: primeiro as 1.000 portas mais comuns mais a lista sensível, em todos os IPs; depois as demais portas TCP. `--rapido` faz só a primeira.
- Até 3 IPs em paralelo, com no máximo 500 conexões por segundo por IP.
- Lista sensível: 2375, 2376, 3306, 5432, 5672, 6379, 7700, 8080, 9000, 9200, 11211, 15672, 27017 e similares.
- **Porta aberta não prova serviço acessível.** Um proxy com allowlist pode aceitar o TCP e fechar em seguida. Por isso há uma sonda somente leitura por protocolo, com e sem TLS/SNI usando os hosts daquele IP: `PING` no Redis, `hello` no MongoDB, `SSLRequest` no Postgres e `GET /` nos serviços HTTP. Nunca envia credencial nem lê dados.

| Resultado da sonda | Gravidade |
|---|---|
| Banco, fila ou Docker API aceita comandos sem autenticação | crítico |
| Banco ou fila responde pela internet, mas exige autenticação | alto |
| Porta sensível aberta, sem resposta do serviço | baixo, confiança baixa |

Para confirmar falta de autenticação no MongoDB, a sonda pode usar `listDatabases` com `nameOnly`, sem gravar os nomes. No Postgres não há confirmação sem tentar login, então o máximo é alto.

### TLS
Validade e cadeia, nome do certificado, vencimento em menos de 21 dias, TLS 1.0/1.1 e cifras fracas (`ssl-enum-ciphers` do nmap), redirecionamento de HTTP para HTTPS e HSTS.

### DNS e e-mail
SPF, DMARC, CAA, DNSSEC e CNAME órfão. DKIM só pode ser conferido por seletores comuns; não achar é informativo, não falha.

### Web
CSP, proteção contra iframe, `nosniff`, Referrer-Policy, flags de cookies, conteúdo misto, versão do servidor exposta e listagem de diretório.

### API
- OpenAPI/Swagger e introspecção GraphQL públicos.
- CORS que reflete qualquer origem; com credenciais, é alto.
- Stack trace em resposta de erro a um caminho inexistente.
- Se houver OpenAPI público: até 30 operações `GET`, sem parâmetros obrigatórios, que declaram exigir autenticação. Resposta 2xx sem credencial é alto, confiança média.
- Rate limit: só registra os headers observados. Não gera carga.

### Vazamentos
- `.env`, `.git/HEAD`, backups, dumps, `actuator`, `server-status` e source maps.
- Segredos em até 30 arquivos JavaScript do próprio domínio.
- **Status 200 não basta.** Muitas aplicações respondem 200 para tudo. Cada arquivo exige assinatura de conteúdo e comparação com a resposta de um caminho aleatório.
- Chave encontrada nunca é usada para testar se funciona.

### Painéis
Traefik, Keycloak, n8n, Portainer, Grafana, RabbitMQ e similares. Aberto sem login é crítico; tela de login pública é baixo. A interface web do RabbitMQ (15672) segue esta regra; a porta de mensagens (5672) segue a tabela de portas.

### Nuclei
Complementa os itens acima com uma lista permitida: `exposures`, `misconfiguration`, `exposed-panels` e `takeovers`. Exclui as tags `intrusive`, `dos`, `fuzz`, `bruteforce` e `default-login`. Interações externas (OAST) ficam desligadas. A versão dos templates é fixa e registrada no relatório. Achados repetidos são unidos aos da própria CLI.

### Gravidades [proposta]

As gravidades ficam em uma tabela de dados, fáceis de ajustar. As já definidas acima continuam valendo.

| Gravidade | Achados |
|---|---|
| crítico | `.env` com segredos, dump de banco, chave privada ou credencial secreta em JavaScript |
| alto | `.git` exposto, `.env` sem segredos reconhecidos, backup de código, certificado vencido ou inválido, CNAME órfão (confiança média) |
| médio | TLS 1.0/1.1 ou cifra fraca, HTTP sem redirecionamento, HSTS ausente, SPF ou DMARC ausente, stack trace, listagem de diretório, cookie de sessão sem `Secure` ou `HttpOnly`, certificado perto do vencimento |
| baixo | CSP ausente, demais headers, Swagger ou introspecção GraphQL públicos, source map, versão do servidor, CORS que reflete origem sem credenciais |
| info | CAA, DNSSEC e DKIM não encontrados, headers de rate limit, chaves públicas por natureza (Firebase, Google Maps, Stripe `pk_`) |

Achados do Nuclei usam a gravidade do template (`critical`, `high`, `medium`, `low`, `info`) com confiança média.

## Modelo de dados

**Execução de teste:** `passou`, `falhou`, `inconclusivo`, `nao_executado` ou `nao_aplicavel`, com motivo.

**Achado:** `id`, `regra`, `alvo` (host, IP, porta), `gravidade` (critico, alto, medio, baixo, info), `confianca` (alta, media, baixa), `titulo`, `impacto`, `correcao`, `evidencia`, `causa` opcional.

O `id` é o hash de regra + host ou IP + porta + local, sem data, versão ou texto do banner. Assim, a comparação entre execuções poderá ser feita depois com os relatórios já gravados.

O JSON registra a versão do esquema, das regras, das ferramentas e dos templates.

## Nota [proposta]

| Categoria | Peso |
|---|---|
| Portas e painéis | 30 |
| Vazamentos | 20 |
| TLS | 15 |
| Web | 15 |
| API | 15 |
| DNS e e-mail | 5 |

- Cada categoria começa em 100 e perde: crítico 100, alto 40, médio 15, baixo 5. O mínimo é 0. A mesma regra desconta uma vez por host.
- Achado `info` ou de confiança baixa aparece, mas não desconta.
- Categoria não aplicável sai da conta e seu peso é redistribuído.
- Faixas: A de 90 a 100, B de 80 a 89, C de 70 a 79, D de 60 a 69, F abaixo de 60.
- Teto: com um crítico, 59 (F). Com um alto, 79 (C). O teto exige confiança média ou alta.
- **Cobertura:** calculada por categoria (testes concluídos sobre aplicáveis) e combinada pelos mesmos pesos da nota. Concluído é `passou` ou `falhou`. Um teste é uma regra aplicada a um alvo.
- Categoria aplicável sem nenhum teste concluído fica sem nota, não com 100, e reduz a cobertura.
- A nota é "inconclusiva" se a cobertura ficar abaixo de 70% ou se a primeira etapa de portas não terminar em um IP `direto`. Se só a segunda etapa não terminar, a nota sai com aviso.
- Um crítico confirmado mostra F mesmo com cobertura baixa. Um alto confirmado mostra "inconclusiva, no máximo C".
- Em `borda` e `terceiro`, portas são `nao_aplicavel`, e o relatório avisa: "Portas do servidor de origem não verificadas".
- Achados de um IP valem para todos os hosts que apontam para ele.
- A nota do domínio é a do pior host com nota, com a de todos ao lado. Se houver hosts inconclusivos, aparece como parcial, com a quantidade.

## Segurança da própria ferramenta

- Tudo o que vem do alvo é hostil: escapado no HTML, com sequências de controle removidas no terminal e sem uso de shell (`execFile` com lista de argumentos).
- O HTML é um arquivo único, sem JavaScript nem recursos externos, com CSP restritiva.
- Segredos são mascarados **antes** de gravar: tipo, 4 primeiros caracteres e tamanho. Corpos de resposta são cortados em 2 KB e também mascarados.
- Relatórios com permissão 0600.
- A conexão usa o IP já validado no escopo. Redirecionamento só é seguido dentro do domínio autorizado.
- Limites HTTP: 10 requisições por segundo e 5 simultâneas por host, 10 s por requisição e 5 MB por resposta. Limites do nmap: 20 min por IP. Estouro vira `inconclusivo`.
- Limite total de 3 h por execução. Resultados parciais são gravados ao fim de cada host. O volume esperado é de dezenas de hosts em poucos servidores; retomar uma execução fica para depois.
- Se o alvo responder 429 ou bloquear de forma repetida, a CLI para de insistir e marca o restante como `inconclusivo`.
- User-Agent identificável e genérico (`scan-cli/<versão>`), sem dados pessoais ou da empresa.
- Ctrl+C encerra os subprocessos e grava o relatório parcial, marcado como incompleto.

Observação: crt.sh e as fontes do subfinder recebem o nome do domínio consultado. Isso é inerente à descoberta e consta no `--help`.

## Saída

Resumo no terminal e, em `./relatorios/<host>/<data-hora>/`, `relatorio.html` e `relatorio.json`.

    api.exemplo.com.br                       Nota C (79)   Cobertura 94%
    Tipo: API      IP: 203.0.113.10 (direto)
    Portas: 80, 443, 5432

    ALTO   Postgres acessível pela internet
           api.exemplo.com.br:5432, respondeu ao SSLRequest
           Correção: restringir a porta por firewall ou allowlist

    Não testado: DNSSEC (sem resposta do resolvedor)

| Código | Significado |
|---|---|
| 0 | Varredura concluída |
| 1 | Achado no nível de `--fail-on` ou acima, com confiança média ou alta |
| 2 | Erro de uso ou de execução |
| 3 | Domínio não autorizado |
| 4 | Com `--fail-on`: nenhum achado no nível, mas o resultado foi inconclusivo ou incompleto |

## Implementação

- Projeto em `/Users/oliveira/workspace/scan`. TypeScript, Node, **pnpm** e Vitest.
- `nmap` é obrigatório para portas e já está instalado. `nuclei` e `subfinder` são opcionais: sem eles, os testes correspondentes ficam `nao_executado` e o `scan doctor` mostra como instalar.
- Funciona em macOS e Linux. A primeira versão é para a máquina do usuário; empacotar para CI e para os times fica para depois.
- **Origem da varredura:** o resultado vale para a rede de onde ela roda. Se o IP do usuário estiver em uma allowlist ou VPN, um serviço restrito parecerá público. O relatório traz esse aviso e pede confirmação a partir de outra rede para achados de portas. O IP de origem não é consultado em serviço externo.
- Execução direta na máquina, não em Docker, porque a rede do Docker Desktop pode distorcer a varredura de portas.
- Cada verificação é um módulo com a mesma interface: recebe o alvo e um cliente de rede com limites, e devolve execuções e achados. Não abre conexões por conta própria.

## Testes

- Unitários: nota, tetos, cobertura, id estável, mascaramento, domínio raiz e escopo.
- Laboratório local em Docker Compose: Redis sem senha, Redis com senha, Postgres, proxy TCP que aceita e fecha, nginx com `.env` e `.git` expostos, SPA que responde 200 para tudo e um alvo limpo.
- Critério de aceite: acha todas as falhas plantadas e não produz achado médio ou maior no alvo limpo nem na SPA.
- IPs privados são bloqueados em uso normal. Só o código de teste pode liberá-los, sem opção na CLI.
- O primeiro uso contra um domínio real é feito pelo usuário.

## Decisões para quem constrói

Bibliotecas de CLI, HTTP e DNS, nomes de arquivos, visual do HTML, lista de nomes comuns e textos de correção.

## Ajustes feitos na implementação

- Postgres: responder ao `SSLRequest` não basta, porque o Traefik responde sozinho. A sonda completa o TLS e envia uma versão de protocolo inválida, sem usuário nem senha.
- Bancos atrás de proxy TLS são testados com todos os hosts conhecidos daquele IP.
- Portas abertas desconhecidas também recebem as sondas de banco, até 30 por IP.
- Nuclei roda só gravidade média, alta e crítica, para caber no limite de 3 horas.
- Servidor que responde 403 a tudo, ou que passa a bloquear no meio, deixa os testes de conteúdo inconclusivos.
- Host sem serviço aparece como "Sem serviço" e não conta como inconclusivo.
- Sem acesso IPv6 na máquina, as portas IPv6 ficam como não testadas, com aviso, sem anular a nota.
- Se o crt.sh falhar, a CLI usa o Cert Spotter e avisa.
- `GET` com nome de ação (logout, run, export e similares) nunca é chamado.
- A URL precisa ter um domínio; IP é recusado.
- Ctrl+C sai com código 130.

## Ajustes de 2026-12-31 (regras versão 2)

- Site que entrega conteúdo ou pede login em HTTP, sem HTTPS na porta 443, é achado alto e limita a nota a C.
- Endereço que não se identifica como web nem API recebe os testes de API. Antes, eles não se aplicavam, e uma API fechada podia tirar A sem ter sido testada.
- CSP só é aceita se restringir scripts; `frame-ancestors` e `X-Frame-Options`, se restringirem iframes. HSTS com menos de 180 dias e cookie de sessão sem `SameSite=Lax` ou `Strict` são achados baixos.
- Servidor que só aceita TLS 1.0 ou 1.1 é testado normalmente, em vez de aparecer como "não respondeu".
- O HTML é lido sem montar a árvore de tags, que em uma página hostil travava o processo.

### Segunda parte (regras versão 3)

- Os relatórios saem de `./relatorios` para `~/.local/share/scan-cli/relatorios`, com `--saida` para mudar. Na pasta atual, a lista de falhas podia ir parar no repositório de outro projeto.
- `scan comparar`, antes previsto para a segunda fase. Achado que sumiu sem prova de correção aparece como "sem confirmação".
- `scan aceitar`, `aceitos` e `revogar`: risco aceito exige motivo, vence em até um ano e continua contando na nota. Só deixa de acionar o `--fail-on`.
- CORS é testado também em `/api`, na documentação, no GraphQL e em até 5 consultas documentadas. A versão do servidor é verificada também em APIs.
- CI no GitHub Actions, com testes, laboratório e auditoria de dependências.
