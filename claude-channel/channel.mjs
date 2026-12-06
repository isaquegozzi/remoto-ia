import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';

const LOOPBACK_HOST_RE = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;
export const permissionRe = /^\s*(y|yes|n|no)\s+([a-km-z]{5})\s*$/i;

export function safeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const trimmedExpected = expected.trim();
  if (!trimmedExpected) return false;
  const hashA = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(trimmedExpected, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB) && provided.length === trimmedExpected.length;
}

export function createChannelHttpServer({
  token = '',
  maxBodyBytes = 1024 * 1024,
  onPermission = async () => {},
  onMessage = async () => {}
} = {}) {
  const listeners = new Set();
  let nextId = 1;

  function send(payload) {
    const text = JSON.stringify(payload);
    for (const res of [...listeners]) {
      try {
        res.write(`data: ${text}\n\n`);
      } catch {
        listeners.delete(res);
      }
    }
  }

  function isAuthorized(req) {
    const header = req.headers['x-remoto-token'];
    if (typeof header !== 'string') return false;
    return safeTokenEqual(header, token);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const hostHeader = String(req.headers.host || '').trim();
      if (hostHeader && !LOOPBACK_HOST_RE.test(hostHeader)) {
        return res.writeHead(403).end('forbidden');
      }

      // Fail closed: require a configured non-empty token and matching header on ALL endpoints.
      if (!isAuthorized(req)) {
        return res.writeHead(403).end('forbidden');
      }

      const url = new URL(req.url || '/', `http://${hostHeader || '127.0.0.1'}`);

      if (req.method === 'GET' && url.pathname === '/events') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive'
        });
        res.write(': connected\n\n');
        listeners.add(res);
        req.on('close', () => listeners.delete(res));
        return;
      }

      if (req.method !== 'POST' || url.pathname !== '/') {
        return res.writeHead(404).end('not found');
      }

      const decoder = new StringDecoder('utf8');
      let body = '';
      let totalBytes = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > maxBodyBytes) {
          return res.writeHead(413).end('payload too large');
        }
        body += decoder.write(buf);
      }
      body += decoder.end();

      const m = permissionRe.exec(body);
      if (m) {
        await onPermission({
          request_id: m[2].toLowerCase(),
          behavior: m[1].toLowerCase().startsWith('y') ? 'allow' : 'deny'
        });
        return res.writeHead(200).end('verdict recorded');
      }

      const chat_id = String(nextId++);
      await onMessage({ content: body, meta: { chat_id } });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, chat_id }));
    } catch {
      if (!res.headersSent) {
        res.writeHead(500).end('internal error');
      } else {
        try { res.end(); } catch {}
      }
    }
  });

  return { server, listeners, send };
}

async function main() {
  const [
    { Server },
    { StdioServerTransport },
    { ListToolsRequestSchema, CallToolRequestSchema },
    { z }
  ] = await Promise.all([
    import('@modelcontextprotocol/sdk/server/index.js'),
    import('@modelcontextprotocol/sdk/server/stdio.js'),
    import('@modelcontextprotocol/sdk/types.js'),
    import('zod')
  ]);

  const PORT = Number(process.env.REMOTO_CLAUDE_CHANNEL_PORT || 8788);
  const TOKEN = (process.env.REMOTO_CLAUDE_CHANNEL_TOKEN || '').trim();
  if (!TOKEN) {
    process.stderr.write('[remoto-ia/channel] REMOTO_CLAUDE_CHANNEL_TOKEN não definido; todas as requisições HTTP serão negadas (fail-closed).\n');
  }

  const mcp = new Server(
    { name: 'remoto-ia', version: '0.1.0' },
    {
      capabilities: {
        experimental: {
          'claude/channel': {},
          'claude/channel/permission': {}
        },
        tools: {}
      },
      instructions: 'Mensagens chegam como <channel source="remoto-ia" chat_id="...">. Execute a solicitação e use a ferramenta reply para enviar a resposta final de volta, preservando o chat_id.'
    }
  );

  const channel = createChannelHttpServer({
    token: TOKEN,
    onPermission: async (params) => {
      await mcp.notification({
        method: 'notifications/claude/channel/permission',
        params
      });
    },
    onMessage: async (params) => {
      await mcp.notification({
        method: 'notifications/claude/channel',
        params
      });
    }
  });

  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{
      name: 'reply',
      description: 'Enviar uma resposta final para a interface Remoto IA',
      inputSchema: {
        type: 'object',
        properties: {
          chat_id: { type: 'string' },
          text: { type: 'string' }
        },
        required: ['chat_id', 'text']
      }
    }]
  }));

  mcp.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name !== 'reply') throw new Error(`Ferramenta desconhecida: ${req.params.name}`);
    const { chat_id, text } = req.params.arguments || {};
    channel.send({ type: 'reply', chat_id, text });
    return { content: [{ type: 'text', text: 'Resposta enviada ao Remoto IA.' }] };
  });

  const PermissionRequestSchema = z.object({
    method: z.literal('notifications/claude/channel/permission_request'),
    params: z.object({
      request_id: z.string(),
      tool_name: z.string(),
      description: z.string(),
      input_preview: z.string()
    })
  });

  mcp.setNotificationHandler(PermissionRequestSchema, async ({ params }) => {
    channel.send({ type: 'permission_request', ...params });
  });

  await mcp.connect(new StdioServerTransport());
  channel.server.listen(PORT, '127.0.0.1');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await main();
}
