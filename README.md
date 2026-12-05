# Remoto IA

Interface web mobile-first para comandar agentes de código (**Codex CLI** e **Claude Code**) instalados no seu PC a partir do celular, via host local seguro (`127.0.0.1`) ou relay WebSocket opcional.

**Stack:** Node.js 20+ (HTTP nativo, sem frameworks) · HTML/CSS/JS puro · JSON-RPC 2.0 (stdio) · SSE · WebSocket (`ws`) · MCP (experimental)

---

## Como funciona

O agente continua executando no ambiente real do computador; o navegador no celular atua apenas como controle remoto:

- **Host local (`bridge.js`):** servidor HTTP + SSE em Node puro escutando somente em `127.0.0.1`, com lista explícita de origens CORS e pareamento por token longo.
- **Adaptador Codex:** inicia `codex app-server` via JSON-RPC por stdio, com login por *device code*, sessões/threads, fila sequencial, modo *steer*, streaming ao vivo, interrupção e aprovação remota.
- **Adaptador Claude Code:** executa `claude -p` com saída `stream-json`, persistência/retomada de sessão (`--resume`) e interrupção de processo, além de protótipo experimental em `claude-channel/` (MCP).
- **Relay WebSocket (`relay/`):** permite controlar o PC fora da rede local sem abrir portas no roteador — o host inicia a conexão de saída para o relay.

---

## Estrutura do projeto

```text
bridge.js               # Host HTTP/SSE, rotas da API e cliente do relay
lib/codex-app-server.js # Cliente JSON-RPC 2.0 para o Codex App Server
lib/claude-cli.js       # Driver de execução e streaming do Claude Code CLI
lib/state-store.js      # Persistência local de estado e pareamento
relay/                  # Servidor e cliente WebSocket para acesso remoto
claude-channel/         # Protótipo experimental baseado em MCP Channels
index.html, app.js, styles.css  # Interface web mobile-first sem build
```

---

## Como executar

### Pré-requisitos

- **Node.js 20+**
- **Codex CLI** (`codex`) e/ou **Claude Code** (`claude`) instalados no PC *(fluxo testado principalmente no Windows 10/11)*

### Host local

```bash
npm install
npm run host
```

O terminal exibirá a URL local (`http://127.0.0.1:8081`) e o *pairing token*. Abra a interface, acesse **Config** e informe o token.

### Acesso remoto via Relay

No servidor do relay (atrás de um proxy HTTPS/TLS para expor `wss://`):

```bash
npm install
npm run relay
```

No PC do host, exporte as variáveis de ambiente (o projeto não usa `dotenv`) e inicie o host:

```bash
export REMOTO_RELAY_URL="wss://relay.seudominio.com"
export REMOTO_HOST_ID="MEU-PC"
npm run host
```

### Variáveis principais

| Variável | Descrição | Padrão |
| :--- | :--- | :--- |
| `REMOTO_PORT` | Porta do host local | `8081` |
| `REMOTO_PAIRING_TOKEN` | Token de pareamento | Gerado automaticamente |
| `REMOTO_ALLOWED_ORIGINS` | Origens permitidas no CORS | — |
| `REMOTO_RELAY_URL` | Endereço `wss://` do relay | Desligado |
| `REMOTO_HOST_ID` | Identificador do host no relay | `os.hostname()` |
| `PORT` | Porta do servidor relay | `8787` |

### Verificação de sintaxe

```bash
npm run check
```

---

## Estado atual e próximos passos

Protótipo funcional na versão **2.0.0** com fluxo principal do Codex completo e execução/streaming via CLI no Claude Code. Pendências principais antes de uso público em produção:

- Autenticação multiusuário, TLS nativo, expiração/rotação de tokens e rate limiting no relay.
- Fluxo interativo de aprovação remota no modo CLI do Claude Code.
- Seletor de diretório de projeto na interface web.

## Licença

[MIT](LICENSE)
