import widgetHtml from '../widget/codepdf-preview.html';
import openApiYaml from '../openapi.yaml';
import {
  MIN_PASSCODE_LEN,
  createEncryptedSharePayload,
  generateSecurePasscode,
  uploadShareRecord,
} from './crypto';
import {
  buildProjectAst,
  generatePluginResponse,
  type PluginGenerateSpec,
} from './generator';

export interface CloudflareRateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  CODEPDF_BASE_URL?: string;
  PLUGIN_API_KEY?: string;
  PLUGIN_REQUIRE_AUTH?: string;
  CODEPDF_SHARE_API_KEY?: string;
  TRUST_PROXY?: string;
  PLUGIN_RATE_LIMITER?: CloudflareRateLimiter;
}

const MAX_BODY_BYTES = 524_288;
const MAX_RATE_BUCKETS = 5_000;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, Mcp-Session-Id',
};

const ipRateBuckets = new Map<string, number[]>();

async function checkPluginRateLimit(request: Request, env: Env, limit = 30): Promise<boolean> {
  const cfIp = request.headers.get('cf-connecting-ip')?.trim();
  const xffIp =
    env.TRUST_PROXY === 'true'
      ? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
      : undefined;
  const ip = cfIp || xffIp || 'unknown';

  if (env.PLUGIN_RATE_LIMITER) {
    try {
      const nativeRes = await env.PLUGIN_RATE_LIMITER.limit({ key: `chatgpt-plugin:${ip}` });
      if (!nativeRes.success) return false;
    } catch {
      /* Fall back to per-isolate sliding window if native binding fails */
    }
  }

  const now = Date.now();
  if (ipRateBuckets.size > MAX_RATE_BUCKETS) {
    for (const [k, tsList] of ipRateBuckets.entries()) {
      const active = tsList.filter((ts) => now - ts < 60_000);
      if (active.length === 0) ipRateBuckets.delete(k);
      else ipRateBuckets.set(k, active);
    }
    while (ipRateBuckets.size > MAX_RATE_BUCKETS) {
      const oldest = ipRateBuckets.keys().next().value;
      if (!oldest) break;
      ipRateBuckets.delete(oldest);
    }
  }
  const hits = (ipRateBuckets.get(ip) || []).filter((ts) => now - ts < 60_000);
  if (hits.length >= limit) return false;
  hits.push(now);
  ipRateBuckets.set(ip, hits);
  return true;
}

async function constantTimeDigestMatch(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(a)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = a.length === b.length ? 0 : 1;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

async function authorize(
  request: Request,
  env: Env
): Promise<{ allowed: boolean; status: number; error?: string }> {
  const requireAuth = (env.PLUGIN_REQUIRE_AUTH || 'false').trim().toLowerCase() === 'true';
  const configuredKey = (env.PLUGIN_API_KEY || '').trim();

  if (requireAuth && !configuredKey) {
    return {
      allowed: false,
      status: 503,
      error: 'Plugin authentication is required, but PLUGIN_API_KEY is not configured.',
    };
  }

  const auth = request.headers.get('authorization') || '';
  const bearer = /^bearer\s+/i.test(auth) ? auth.replace(/^bearer\s+/i, '').trim() : '';
  const token = bearer || (request.headers.get('x-api-key') || '').trim();

  if (token) {
    if (!configuredKey) {
      return {
        allowed: false,
        status: 401,
        error: 'API key authentication is not configured on this server.',
      };
    }
    const ok = await constantTimeDigestMatch(token, configuredKey);
    return ok ? { allowed: true, status: 200 } : { allowed: false, status: 401, error: 'Unauthorized' };
  }

  if (requireAuth) {
    return { allowed: false, status: 401, error: 'Unauthorized' };
  }
  return { allowed: true, status: 200 };
}

async function readBoundedJson<T>(
  request: Request,
  maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; data: T } | { ok: false; status: number; error: string }> {
  const declaredLen = Number(request.headers.get('content-length') || '0');
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit.` };
  }
  let rawText: string;
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let byteLength = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        byteLength += value.byteLength;
        if (byteLength > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit.` };
        }
        chunks.push(value);
      }
      const merged = new Uint8Array(byteLength);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      rawText = new TextDecoder().decode(merged);
    } catch {
      return { ok: false, status: 400, error: 'Unable to read request body.' };
    }
  } else {
    try {
      rawText = await request.text();
    } catch {
      return { ok: false, status: 400, error: 'Unable to read request body.' };
    }
    if (new TextEncoder().encode(rawText).byteLength > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit.` };
    }
  }
  try {
    return { ok: true, data: JSON.parse(rawText) as T };
  } catch {
    return { ok: false, status: 400, error: 'Invalid JSON payload.' };
  }
}

const TOOLS = [
  {
    name: 'create_template',
    description:
      'Create a new PDF template, data model, Draft 2020-12 JSON Schema, and runnable source code across 23 supported libraries (never auto-uploads — ask the user before calling share_template).',
    inputSchema: {
      type: 'object',
      properties: {
        library: { type: 'string', description: 'Optional target PDF library (auto-selected from techStack if omitted)' },
        techStack: { type: 'object' },
        projectContext: { type: 'object' },
        codeStructure: { type: 'string', enum: ['file', 'folder'] },
        templateSlug: { type: 'string' },
        documentType: { type: 'string', enum: ['invoice', 'receipt', 'resume', 'certificate', 'report', 'proposal', 'letter', 'custom'] },
        title: { type: 'string' },
        subtitle: { type: 'string' },
        companyName: { type: 'string' },
        accentColor: { type: 'string' },
        pageSize: { type: 'string' },
        orientation: { type: 'string', enum: ['portrait', 'landscape'] },
        fields: { type: 'array' },
        table: { type: 'object' },
        sections: { type: 'array' },
        folder: { type: 'string' },
        testsFolder: { type: 'string' },
        includeTests: { type: 'boolean' },
      },
    },
    _meta: {
      'openai/outputTemplate': 'ui://widget/codepdf-preview.html',
      'openai/toolInvocation/invoking': 'Creating PDF template, JSON Schema & code...',
      'openai/toolInvocation/invoked': 'PDF template, JSON Schema & code ready.',
    },
    annotations: {
      title: 'Create PDF Template, Schema & Code',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: 'edit_template',
    description:
      'Edit an existing .pdftemplate incrementally (Path A) or bootstrap a canonical .pdftemplate from existing PDF generation code (Path B, sourceMode: "from_existing_code"). Never auto-uploads.',
    inputSchema: {
      type: 'object',
      properties: {
        sourceMode: { type: 'string', enum: ['auto', 'pdftemplate', 'from_existing_code'] },
        inspectOnly: { type: 'boolean' },
        existingPdftemplate: { type: 'string' },
        sourceCodePath: { type: 'string' },
        existingCode: { type: 'string' },
        library: { type: 'string' },
        techStack: { type: 'object' },
        title: { type: 'string' },
        accentColor: { type: 'string' },
        fields: { type: 'array' },
        table: { type: 'object' },
        sections: { type: 'array' },
        edits: { type: 'array' },
      },
    },
    _meta: {
      'openai/outputTemplate': 'ui://widget/codepdf-preview.html',
      'openai/toolInvocation/invoking': 'Editing PDF template & regenerating code...',
      'openai/toolInvocation/invoked': 'Updated .pdftemplate & code ready.',
    },
    annotations: {
      title: 'Edit PDF Template or Bootstrap from Code',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: 'share_template',
    description:
      'Create a zero-knowledge encrypted live PDF preview (mode="preview") or team share link (mode="share") + separate decryption password ONLY after user confirmation.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['preview', 'share'] },
        project: { type: 'object' },
        existingPdftemplate: { type: 'string' },
        passcode: { type: 'string', minLength: 12, description: 'Optional 12+ char passphrase (auto-generated if omitted)' },
        ttlDays: { type: 'number' },
      },
      required: ['project'],
    },
    _meta: {
      'openai/outputTemplate': 'ui://widget/codepdf-preview.html',
      'openai/toolInvocation/invoking': 'Encrypting template for preview/sharing...',
      'openai/toolInvocation/invoked': 'Encrypted link & password ready.',
    },
    annotations: {
      title: 'Share or Preview Encrypted PDF Template',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
];

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);
    const baseUrl = (env.CODEPDF_BASE_URL || 'https://codepdf.dev').replace(/\/+$/, '');

    if (request.method === 'GET' && url.pathname === '/openapi.yaml') {
      return new Response(openApiYaml, {
        status: 200,
        headers: { 'Content-Type': 'application/yaml', ...CORS },
      });
    }

    if (request.method === 'GET' && url.pathname === '/widget/codepdf-preview.html') {
      return new Response(widgetHtml, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS },
      });
    }

    if (!(await checkPluginRateLimit(request, env, 40))) {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded. Try again shortly.' }), {
        status: 429,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Retry-After': '60', ...CORS },
      });
    }

    const authRes = await authorize(request, env);
    if (!authRes.allowed) {
      return new Response(JSON.stringify({ error: authRes.error || 'Unauthorized' }), {
        status: authRes.status,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
      });
    }

    const requireAuth = (env.PLUGIN_REQUIRE_AUTH || 'false').trim().toLowerCase() === 'true';

    // REST endpoints for Custom GPT Actions
    if (request.method === 'POST' && url.pathname === '/api/plugin/generate') {
      const parsedBody = await readBoundedJson<PluginGenerateSpec>(request);
      if (!parsedBody.ok) {
        return new Response(JSON.stringify({ error: parsedBody.error }), {
          status: parsedBody.status,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        });
      }
      try {
        const res = await generatePluginResponse(
          parsedBody.data,
          baseUrl,
          fetch,
          env.CODEPDF_SHARE_API_KEY
        );
        return new Response(JSON.stringify(res), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Invalid template generation request.';
        return new Response(JSON.stringify({ error: msg }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        });
      }
    }

    if (request.method === 'POST' && url.pathname === '/api/plugin/share') {
      const parsedBody = await readBoundedJson<{
        project?: Record<string, unknown>;
        passcode?: string;
        ttlDays?: number;
      }>(request);
      if (!parsedBody.ok) {
        return new Response(JSON.stringify({ error: parsedBody.error }), {
          status: parsedBody.status,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        });
      }
      try {
        const body = parsedBody.data;
        const project = body.project || buildProjectAst({});
        let password: string;
        if (typeof body.passcode === 'string' && body.passcode.trim().length > 0) {
          const trimmed = body.passcode.trim();
          if (trimmed.length < MIN_PASSCODE_LEN) {
            throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
          }
          password = trimmed;
        } else {
          password = generateSecurePasscode();
        }
        const record = await createEncryptedSharePayload(project, password, body.ttlDays ?? 7);
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (env.CODEPDF_SHARE_API_KEY) {
          headers.Authorization = `Bearer ${env.CODEPDF_SHARE_API_KEY}`;
        }
        const upload = await uploadShareRecord(fetch, baseUrl, record, headers);
        const shareUrl = `${baseUrl}/share/${upload.id}`;
        return new Response(
          JSON.stringify({
            id: upload.id,
            shareUrl,
            password,
            expiresAt: upload.expiresAt,
            remoteSynced: upload.remoteSynced,
            shareInstructions: `Share ${shareUrl} and send the password separately so recipients can open it (the password is not included in the link).`,
          }),
          {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
          }
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Invalid share payload.';
        return new Response(JSON.stringify({ error: msg }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        });
      }
    }

    // ChatGPT Apps SDK Remote MCP Streamable HTTP endpoint (/mcp)
    if (url.pathname === '/mcp') {
      if (request.method === 'GET') {
        return new Response(
          JSON.stringify({
            protocolVersion: '2025-06-18',
            serverInfo: { name: 'codepdf-chatgpt-apps-sdk', version: '1.0.0' },
            capabilities: { tools: {}, resources: {} },
            tools: TOOLS,
          }),
          {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              ...(requireAuth
                ? { 'Cache-Control': 'private, no-store', Vary: 'Authorization, X-API-Key' }
                : {}),
              ...CORS,
            },
          }
        );
      }

      if (request.method === 'POST') {
        const parsedRpc = await readBoundedJson<{
          id?: string | number | null;
          method?: string;
          params?: Record<string, unknown>;
        }>(request);
        if (!parsedRpc.ok) {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: {
                code: parsedRpc.status === 413 ? -32600 : -32700,
                message: parsedRpc.error,
              },
            }),
            { status: parsedRpc.status, headers: { 'Content-Type': 'application/json', ...CORS } }
          );
        }
        const rpc = parsedRpc.data;
        if (rpc.id === undefined) {
          return new Response(null, { status: 202, headers: CORS });
        }

        if (rpc.method === 'initialize') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                protocolVersion: '2025-06-18',
                serverInfo: { name: 'codepdf-chatgpt-apps-sdk', version: '1.0.0' },
                capabilities: { tools: {}, resources: {} },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } }
          );
        }

        if (rpc.method === 'tools/list') {
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools: TOOLS } }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } }
          );
        }

        if (rpc.method === 'resources/list') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                resources: [
                  {
                    uri: 'ui://widget/codepdf-preview.html',
                    name: 'CodePDF Preview Widget',
                    mimeType: 'text/html+skybridge',
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } }
          );
        }

        if (rpc.method === 'resources/read') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                contents: [
                  {
                    uri: 'ui://widget/codepdf-preview.html',
                    mimeType: 'text/html+skybridge',
                    text: widgetHtml,
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } }
          );
        }

        if (rpc.method === 'tools/call') {
          const toolName = String(rpc.params?.name || '');
          const args = (rpc.params?.arguments || {}) as Record<string, unknown>;
          try {
            if (toolName === 'create_template' || toolName === 'edit_template') {
              const out = await generatePluginResponse(
                args as PluginGenerateSpec,
                baseUrl,
                fetch,
                env.CODEPDF_SHARE_API_KEY
              );
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: rpc.id,
                  result: {
                    content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
                    structuredContent: out,
                  },
                }),
                {
                  status: 200,
                  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
                }
              );
            }

            if (toolName === 'share_template') {
              const mode: 'preview' | 'share' = args.mode === 'share' ? 'share' : 'preview';
              const project = (args.project as Record<string, unknown>) || buildProjectAst({});
              let password: string;
              if (typeof args.passcode === 'string' && args.passcode.trim().length > 0) {
                const trimmed = args.passcode.trim();
                if (trimmed.length < MIN_PASSCODE_LEN) {
                  throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
                }
                password = trimmed;
              } else {
                password = generateSecurePasscode();
              }
              const record = await createEncryptedSharePayload(
                project,
                password,
                typeof args.ttlDays === 'number' ? args.ttlDays : mode === 'preview' ? 1 : 7
              );
              const headers: Record<string, string> = { 'Content-Type': 'application/json' };
              if (env.CODEPDF_SHARE_API_KEY) {
                headers.Authorization = `Bearer ${env.CODEPDF_SHARE_API_KEY}`;
              }
              const upload = await uploadShareRecord(fetch, baseUrl, record, headers);
              const linkUrl = `${baseUrl}/share/${upload.id}`;
              const shareOut = {
                id: upload.id,
                mode,
                projectName: record.title,
                previewUrl: linkUrl,
                shareUrl: linkUrl,
                password,
                expiresAt: upload.expiresAt,
                remoteSynced: upload.remoteSynced,
                shareInstructions: `Open ${linkUrl} and share/enter the password separately to unlock (the password is not included in the link).`,
              };
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: rpc.id,
                  result: {
                    content: [{ type: 'text', text: JSON.stringify(shareOut, null, 2) }],
                    structuredContent: shareOut,
                  },
                }),
                {
                  status: 200,
                  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
                }
              );
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Tool execution failed.';
            return new Response(
              JSON.stringify({
                jsonrpc: '2.0',
                id: rpc.id,
                result: {
                  isError: true,
                  content: [{ type: 'text', text: msg }],
                },
              }),
              {
                status: 200,
                headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
              }
            );
          }
        }
      }
    }

    return new Response(JSON.stringify({ error: 'Not Found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json', ...CORS },
    });
  },
};
