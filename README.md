# scan

CLI que verifica de fora a segurança dos nossos sites e APIs. Você passa só a URL; ela descobre o que está exposto, dá uma nota de A a F e explica como corrigir.

```bash
scan exemplo.com.br               # domínio e todos os subdomínios encontrados
scan https://api.exemplo.com.br   # só este endereço, mais DNS e e-mail do domínio
scan exemplo.com.br --rapido      # só as portas mais comuns
scan exemplo.com.br --fail-on alto
scan comparar exemplo.com.br      # o que mudou entre as duas últimas varreduras
scan doctor                       # confere as ferramentas externas
```

## Instalação

Requer Node 22+, pnpm e nmap.

```bash
pnpm install
pnpm build
pnpm link --global   # cria o comando scan
scan doctor
```

Sem instalar o comando: `pnpm scan exemplo.com.br`.

O Nuclei e o subfinder são opcionais. Sem eles, a varredura é menos completa e o relatório informa o que não rodou. Com o Nuclei, conte cerca de 5 minutos a mais por endereço, com até 4 em paralelo. O limite total é de 3 horas.

Para instalar os dois e baixar os testes do Nuclei:

```bash
brew install nuclei subfinder
git clone --depth 1 --branch v10.5.5 https://github.com/projectdiscovery/nuclei-templates "$HOME/.local/share/scan-cli/nuclei-templates-v10.5.5"
```

A versão dos testes é fixa. Se ela mudar, o `scan doctor` mostra o comando atualizado.

## Antes de usar

- **Varra só o que é seu.** Na primeira vez em cada domínio, a CLI pede confirmação e guarda a resposta em `~/.config/scan/autorizados.json`.
- **Use uma rede que não esteja liberada nos seus firewalls.** Se o seu IP estiver em uma allowlist, um banco restrito vai parecer público.
- **Os relatórios são sensíveis.** Ficam em `~/.local/share/scan-cli/relatorios`, só com leitura para o seu usuário. Use `--saida <pasta>` para mudar. Senhas e chaves aparecem mascaradas, mas a lista de falhas não.

## O que ela não faz

Não tenta senhas, não explora falhas, não gera carga e não varre portas de CDN ou de outras empresas. Não encontra falhas de lógica nem de permissão, que dependem de login.

## Como a nota funciona

- Um achado crítico confirmado limita a nota a F; um alto, a C.
- Achado de confiança baixa aparece no relatório, mas não reduz a nota.
- Com menos de 70% dos testes concluídos, ou sem a varredura de portas, a nota é "inconclusiva".
- A nota do domínio é a do endereço em pior situação.

Gravidades e textos ficam em `src/regras.ts`; pesos, em `src/nota.ts`. Ao mudar qualquer um, aumente `VERSAO_REGRAS` em `src/versao.ts`.

## Acompanhar as correções

`scan comparar <endereço>` separa os achados em novos, corrigidos e pendentes. Um achado só aparece como corrigido quando a varredura nova provou isso. Se o teste não rodou ou não terminou, ele fica em "sem confirmação". Também aceita dois arquivos `relatorio.json`.

Para manter um risco conhecido sem que o `--fail-on` acuse sempre o mesmo item:

```bash
scan aceitar <id> --motivo "Só a VPN chega aqui" --ate 2027-03-31
scan aceitos          # lista
scan revogar <id>     # desfaz
```

O id aparece no relatório. O risco aceito continua no relatório e na nota. Ele volta para a lista quando a validade vence (90 dias por padrão, um ano no máximo) ou se ficar mais grave.

## Códigos de saída

| Código | Significado |
|---|---|
| 0 | Concluída |
| 1 | Achado no nível de `--fail-on` ou acima, sem contar os riscos aceitos |
| 2 | Erro de uso ou de execução |
| 3 | Domínio não autorizado |
| 4 | Com `--fail-on`: nada no nível, mas o resultado não foi conclusivo |
| 130 | Interrompida com Ctrl+C |

## Desenvolvimento

```bash
pnpm test        # testes rápidos, sem internet
pnpm test:lab    # sobe alvos vulneráveis em Docker, só em 127.0.0.1, e desmonta no fim
pnpm typecheck
```

O GitHub Actions roda tudo isso e o `pnpm audit` em cada pull request.

Para criar uma verificação: adicione a regra em `src/regras.ts` e um módulo em `src/verificacoes/` com a interface `Verificacao`. Use só o cliente HTTP recebido no contexto, que aplica escopo e limites.

## Licença

[MIT](LICENSE): pode usar, copiar, modificar e distribuir, mantendo o aviso de copyright.
