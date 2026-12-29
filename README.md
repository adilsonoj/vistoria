# scan

CLI que verifica de fora a segurança dos nossos sites e APIs. Você passa só a URL; ela descobre o que está exposto, dá uma nota de A a F e explica como corrigir.

```bash
scan exemplo.com.br               # domínio e todos os subdomínios encontrados
scan https://api.exemplo.com.br   # só este endereço, mais DNS e e-mail do domínio
scan exemplo.com.br --rapido      # só as portas mais comuns
scan exemplo.com.br --fail-on alto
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

## Antes de usar

- **Varra só o que é seu.** Na primeira vez em cada domínio, a CLI pede confirmação e guarda a resposta em `~/.config/scan/autorizados.json`.
- **Use uma rede que não esteja liberada nos seus firewalls.** Se o seu IP estiver em uma allowlist, um banco restrito vai parecer público.
- **Os relatórios são sensíveis.** Ficam em `./relatorios`, só com leitura para o seu usuário. Senhas e chaves aparecem mascaradas, mas a lista de falhas não.

## O que ela não faz

Não tenta senhas, não explora falhas, não gera carga e não varre portas de CDN ou de outras empresas. Não encontra falhas de lógica nem de permissão, que dependem de login.

## Como a nota funciona

- Um achado crítico confirmado limita a nota a F; um alto, a C.
- Achado de confiança baixa aparece no relatório, mas não reduz a nota.
- Com menos de 70% dos testes concluídos, ou sem a varredura de portas, a nota é "inconclusiva".
- A nota do domínio é a do endereço em pior situação.

Gravidades e textos ficam em `src/regras.ts`; pesos, em `src/nota.ts`. Ao mudar qualquer um, aumente `VERSAO_REGRAS` em `src/versao.ts`.

## Códigos de saída

| Código | Significado |
|---|---|
| 0 | Concluída |
| 1 | Achado no nível de `--fail-on` ou acima |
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

Para criar uma verificação: adicione a regra em `src/regras.ts` e um módulo em `src/verificacoes/` com a interface `Verificacao`. Use só o cliente HTTP recebido no contexto, que aplica escopo e limites.
