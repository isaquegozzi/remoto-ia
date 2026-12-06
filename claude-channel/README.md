# Remoto IA — Claude Channel (legado / experimental)

> **Nota:** desde a versão **2.1.0**, a aprovação interativa remota do Claude Code funciona nativamente em `lib/claude-cli.js` via protocolo bidirecional `--input-format stream-json --output-format stream-json --permission-prompt-tool stdio`, sem precisar de flags experimentais nem de processo MCP extra.

Este diretório é mantido apenas como referência experimental de **Claude Code Channels** (`--dangerously-load-development-channels`). Use somente para experimentação local:

1. `npm install`
2. configure seu servidor MCP local apontando para `channel.mjs`;
3. inicie `claude --dangerously-load-development-channels server:remoto-ia`;
4. o Channel sobe em `127.0.0.1:8788`;
5. `POST /` com header `X-Remoto-Token` injeta uma mensagem na sessão;
6. `GET /events` recebe replies e permission requests por SSE;
7. envie `yes abcde` ou `no abcde` por POST para responder a um permission request.
