import {
  SECURITY_HEADERS,
  WORKER_VERSION,
  healthPayload,
  jsonResponse,
  redactSecrets
} from './lib.js';
import { handleScheduled, type Env } from './scheduled.js';

export type { Env } from './scheduled.js';

function withCors(request: Request, response: Response, env: Env): Response {
  const origin = request.headers.get('origin');
  const allowed = (env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const headers = new Headers(response.headers);
  if (origin && allowed.includes(origin)) {
    headers.set('access-control-allow-origin', origin);
    headers.set('vary', 'origin');
  }
  return new Response(response.body, { status: response.status, headers });
}

export class ReplayLockDO {
  constructor(private readonly ctx: DurableObjectState) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/claim') {
      const body = (await request.json()) as { id?: string };
      if (typeof body.id !== 'string' || body.id.length === 0) {
        return jsonResponse({ ok: false, error: 'id required' }, 400);
      }
      const inserted = await this.ctx.blockConcurrencyWhile(async () => {
        const existing = await this.ctx.storage.get<string>(`seen:${body.id}`);
        if (existing) return false;
        await this.ctx.storage.put(`seen:${body.id}`, new Date().toISOString());
        return true;
      });
      return jsonResponse({ ok: true, claimed: inserted });
    }
    if (request.method === 'GET' && url.pathname === '/cursor') {
      const cursor = (await this.ctx.storage.get<string>('cursor')) ?? null;
      return jsonResponse({ ok: true, cursor });
    }
    if (request.method === 'POST' && url.pathname === '/cursor') {
      const body = (await request.json()) as { cursor?: string };
      if (typeof body.cursor !== 'string' || !/^(0|[1-9]\d*)$/.test(body.cursor)) {
        return jsonResponse({ ok: false, error: 'cursor required' }, 400);
      }
      await this.ctx.storage.put('cursor', body.cursor);
      return jsonResponse({ ok: true, cursor: body.cursor });
    }
    return jsonResponse({ ok: false, error: 'not found' }, 404);
  }
}

export async function handleRequest(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') {
    return withCors(
      request,
      new Response(null, {
        status: 204,
        headers: {
          ...SECURITY_HEADERS,
          'access-control-allow-methods': 'GET,OPTIONS',
          'access-control-allow-headers': 'content-type'
        }
      }),
      env
    );
  }
  if (url.pathname === '/favicon.ico') {
    return new Response(null, { status: 204, headers: SECURITY_HEADERS });
  }
  if (url.pathname === '/api/health') {
    return withCors(request, jsonResponse(healthPayload()), env);
  }
  if (url.pathname === '/') {
    return withCors(
      request,
      new Response(`chainguard worker ${WORKER_VERSION}\nSee GET /api/health\n`, {
        status: 200,
        headers: { ...SECURITY_HEADERS, 'content-type': 'text/plain; charset=utf-8' }
      }),
      env
    );
  }
  return withCors(request, jsonResponse({ ok: false, error: 'not found' }, 404), env);
}

const handler = {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handleRequest(request, env);
    } catch (err) {
      return jsonResponse({ ok: false, error: redactSecrets(err instanceof Error ? err.message : 'internal error') }, 500);
    }
  },
  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      handleScheduled(env).catch((err) => {
        console.error(redactSecrets(err instanceof Error ? err.message : 'scheduled failed'));
      })
    );
  }
};

export default handler;
export { handleScheduled };
