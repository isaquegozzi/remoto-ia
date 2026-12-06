# Remoto IA

Interface web mobile-first para comandar agentes de código (**Codex CLI** e **Claude Code**) instalados no seu PC (Linux ou Windows) a partir do celular ou navegador, via host local seguro (`127.0.0.1`) ou relay WebSocket opcional (`wss://`).

**Stack:** Node.js 20+ (HTTP nativo + `node:crypto` + `node:test`, sem frameworks) · HTML/CSS/JS puro · JSON-RPC 2.0 (stdio) · Stream-JSON bidirecional (Claude Code) · SSE autenticado por header/cookie · WebSocket (`ws`)

---

## Como funciona

O agente continua executando no ambiente real do computador; a interface web atua apenas como controle remoto seguro:

- **Host local endurecido (`bridge.js`):** escuta em `127.0.0.1`, protege contra DNS rebinding (validação de `Host`), impõe CORS explícito, Fetch Metadata (`Sec-Fetch-Site`), cabeçalhos de segurança (`CSP` estrita sem `unsafe-inline`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`), rate limiting e proteção contra replay (`X-Remoto-Timestamp` + `X-Remoto-Nonce`).
- **Autenticação por sessão assinada (`lib/security.js`):** o *pairing token* tem expiração e rotação; no pareamento ele é trocado por `accessToken` curto (HMAC-SHA256) e `refreshToken` com rotação e detecção de reuso (revoga a sessão automaticamente se um refresh antigo for reapresentado). No modo local same-origin, a sessão usa cookies `HttpOnly; SameSite=Strict` e o SSE é consumido via `fetch` autenticado — **nenhum token trafega em query string ou fica salvo em `localStorage`**.
- **Allowlist de diretórios (`lib/workspace-policy.js`):** o seletor de pastas na interface e todas as rotas de criação/retomada de threads validam o caminho real (`fs.realpathSync`), bloqueando `..`, escapes por symlink e qualquer diretório fora de `REMOTO_ALLOWED_ROOTS`.
- **Adaptador Codex (`lib/codex-app-server.js`):** inicia `codex app-server` via JSON-RPC 2.0 por stdio com políticas v2 (`on-request` / `workspace-write`), login por *device code*, fila sequencial, modo *steer*, retomada automática e explícita (`thread/resume`), streaming ao vivo, interrupção e aprovação remota.
- **Adaptador Claude Code (`lib/claude-cli.js`):** usa o protocolo bidirecional `--input-format stream-json --output-format stream-json --permission-prompt-tool stdio` (mesmo protocolo do Claude Agent SDK) para streaming, retomada de sessões Remoto IA e sessões nativas locais (`~/.claude/projects/`), interrupção limpa de árvore de processos e **aprovação interativa remota** (`accept`, `acceptForSession`, `decline`, `cancel`) com timeout automático de segurança.
- **Relay WebSocket endurecido (`relay/`):** permite acessar o PC fora da rede local sem abrir portas no roteador — o host autentica no relay com identidade assimétrica **Ed25519** (impedindo sequestro de `hostId`) + `REMOTO_RELAY_SECRET` opcional, clientes autenticam via **challenge-response HMAC** validado diretamente pelo Host (sem enviar o pairing token em texto claro), respostas são roteadas exclusivamente ao cliente solicitante e conexões passam por validação de `Origin`, timeout de handshake, limite de payload e rate limiting.

---

## Estrutura do projeto

```text
bridge.js                  # Host HTTP/SSE seguro, rotas da API e cliente do relay
lib/security.js            # Tokens assinados HMAC, rotação, Ed25519, ReplayGuard, RateLimiter
lib/workspace-policy.js    # Allowlist de diretórios (realpathSync + anti-traversal/symlink)
lib/process-utils.js       # Descoberta de binários e limpeza de processos no Linux/macOS/Windows
lib/state-store.js         # Persistência atômica (modo 0600 em POSIX) de chaves, sessões e threads
lib/codex-app-server.js    # Cliente JSON-RPC 2.0 v2 para o Codex App Server (com thread/resume)
lib/claude-cli.js          # Driver stream-json bidirecional do Claude Code + aprovação remota stdio
relay/                     # Servidor e cliente WebSocket v2 com challenge-response e rate limit
deploy/                    # Units de exemplo para systemd --user no Linux
claude-channel/            # Protótipo legado/experimental baseado em MCP Channels
index.html, app.js, styles.css  # Interface web mobile-first sem build e sem inline scripts
test/                      # Suíte de testes automatizados (node --test)
```

---

## Como executar

### Pré-requisitos

- **Node.js 20+**
- **Codex CLI** (`codex`) e/ou **Claude Code** (`claude`) instalados e autenticados no PC (suporte completo em **Linux**, **macOS** e **Windows**)

### Host local (Linux / macOS / Windows)

```bash
npm install

# Defina a allowlist de pastas de projetos que o host poderá abrir
# Linux/macOS (separador ":"):
export REMOTO_ALLOWED_ROOTS="$HOME/projetos:$HOME/trabalho"
# Windows PowerShell (separador ";"):
# $env:REMOTO_ALLOWED_ROOTS="C:\Projetos;D:\Trabalho"

npm run host
# Ou use ./start-host.sh (Linux/macOS) ou START-HOST.bat (Windows)
```

O terminal exibirá a URL local (`http://127.0.0.1:8081`), a allowlist ativa e o *pairing token* com data de expiração. Abra a interface, acesse **Config** e faça o pareamento.

### Executar como serviço no Linux (`systemd --user`)

```bash
mkdir -p ~/.config/remoto-ia ~/.config/systemd/user
cp .env.example ~/.config/remoto-ia/host.env
# Edite ~/.config/remoto-ia/host.env (ex.: REMOTO_ALLOWED_ROOTS, REMOTO_CLAUDE_BIN, REMOTO_CODEX_BIN)
cp deploy/remoto-ia-host.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now remoto-ia-host.service
```

### Acesso remoto via Relay

No servidor do relay (sempre atrás de um proxy HTTPS/TLS como Nginx, Caddy ou Cloudflare para expor `wss://`):

```bash
npm install
export REMOTO_RELAY_ALLOWED_ORIGINS="https://seu-frontend.vercel.app"
export REMOTO_RELAY_SECRET="gere-um-segredo-longo-aqui"
export REMOTO_TRUST_PROXY=1
npm run relay
```

No PC do host:

```bash
export REMOTO_RELAY_URL="wss://relay.seudominio.com"
export REMOTO_RELAY_SECRET="mesmo-segredo-do-relay"
export REMOTO_HOST_ID="MEU-PC"
export REMOTO_ALLOWED_ROOTS="$HOME/projetos"
npm run host
```

---

## Variáveis de ambiente principais

| Variável | Descrição | Padrão |
| :--- | :--- | :--- |
| `REMOTO_PORT` | Porta do host local | `8081` |
| `REMOTO_HOST_ID` | Identificador do host no relay | `os.hostname()` |
| `REMOTO_ALLOWED_ROOTS` | Allowlist de diretórios de projetos (`:` no Linux/macOS, `;` no Windows ou JSON array) | `process.cwd()` |
| `REMOTO_PAIRING_TOKEN` | Pairing token fixo opcional (se vazio, gerado e rotacionável automaticamente) | Automático |
| `REMOTO_PAIRING_TTL_SEC` | Validade do pairing token gerado automaticamente (segundos) | `86400` |
| `REMOTO_ACCESS_TTL_SEC` | Validade do token de acesso assinado (segundos) | `900` |
| `REMOTO_REFRESH_TTL_SEC` | Validade do token de refresh rotativo (segundos) | `604800` |
| `REMOTO_ALLOWED_ORIGINS` | Origens CORS permitidas no host local | `localhost`/`127.0.0.1` |
| `REMOTO_ALLOWED_HOSTS` | Cabeçalhos `Host` extras permitidos (anti-DNS rebinding) | Loopback |
| `REMOTO_STATE_FILE` | Caminho do arquivo de estado/chaves (salvo em modo `0600` no POSIX) | `.remoto-state.json` |
| `REMOTO_CODEX_BIN` / `REMOTO_CLAUDE_BIN` | Caminho explícito dos binários CLI | Descoberta automática |
| `REMOTO_CLAUDE_APPROVAL_MODE` | Aprovação remota Claude (`stdio` interativo ou `off`) | `stdio` |
| `REMOTO_APPROVAL_TIMEOUT_MS` | Tempo limite antes de negar automaticamente aprovação pendente | `300000` |
| `REMOTO_RELAY_URL` | Endereço `wss://` do relay | Desligado |
| `REMOTO_RELAY_SECRET` | Segredo compartilhado opcional para autenticar hosts no relay | Vazio |
| `REMOTO_RELAY_ALLOWED_ORIGINS` | Origens browser permitidas no upgrade WebSocket do relay | Somente loopback |
| `REMOTO_TRUST_PROXY` | Ler IP real de `X-Forwarded-For` atrás de proxy reverso (`1`/`true`) | `0` |
| `PORT` | Porta do servidor relay | `8787` |

---

## Testes e verificação

```bash
npm run check          # Verificação de sintaxe em todos os módulos JS/MJS
npm test               # Suíte completa (segurança, allowlist, Claude, Codex, HTTP, Relay)
npm run test:security  # Foco nos testes de segurança, allowlist, HTTP e Relay
```

O workflow de CI em [`.github/workflows/ci.yml`](.github/workflows/ci.yml) executa verificação de sintaxe, checagem de higiene CSP no `index.html` e toda a suíte de testes automaticamente no **Ubuntu** e **Windows** com Node.js 20 e 22.

## Licença

[MIT](LICENSE)
