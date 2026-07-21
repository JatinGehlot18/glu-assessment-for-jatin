import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';

const VALID_EMAIL = 'user@example.com';
const VALID_PASSWORD = 'correct-password';

/**
 * A tiny, hermetic fake login app used only by this package's own tests, so integration
 * tests never depend on a real external service or network access. Not part of the
 * published library.
 */
export interface MockLoginApp {
  url: string;
  loginCount: () => number;
  reset: () => void;
  close: () => Promise<void>;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export async function startMockLoginApp(): Promise<MockLoginApp> {
  let loginCount = 0;
  const validSessionTokens = new Set<string>();

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://localhost');

    if (url.pathname === '/' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`
        <html><body>
          <form method="POST" action="/login">
            <input name="email" />
            <input name="password" type="password" />
            <button type="submit">Log in</button>
          </form>
        </body></html>
      `);
      return;
    }

    if (url.pathname === '/login' && req.method === 'POST') {
      const body = await readBody(req);
      const params = new URLSearchParams(body);
      const email = params.get('email');
      const password = params.get('password');

      if (email === VALID_EMAIL && password === VALID_PASSWORD) {
        loginCount += 1;
        const token = randomUUID();
        validSessionTokens.add(token);
        res.writeHead(302, {
          location: '/account',
          'set-cookie': `session=${token}; Path=/; HttpOnly`,
        });
        res.end();
      } else {
        res.writeHead(401, { 'content-type': 'text/plain' });
        res.end('Invalid credentials');
      }
      return;
    }

    if (url.pathname === '/account' && req.method === 'GET') {
      const cookieHeader = req.headers.cookie ?? '';
      const token = cookieHeader
        .split(';')
        .map((c) => c.trim())
        .find((c) => c.startsWith('session='))
        ?.slice('session='.length);

      if (token && validSessionTokens.has(token)) {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html><body><h1>Welcome</h1></body></html>');
      } else {
        res.writeHead(401, { 'content-type': 'text/plain' });
        res.end('Not authenticated');
      }
      return;
    }

    if (url.pathname === '/__test__/login-count' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ count: loginCount }));
      return;
    }

    if (url.pathname === '/__test__/reset' && req.method === 'POST') {
      loginCount = 0;
      validSessionTokens.clear();
      res.writeHead(204);
      res.end();
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}`;

  return {
    url,
    loginCount: () => loginCount,
    reset: () => {
      loginCount = 0;
      validSessionTokens.clear();
    },
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

export const MOCK_CREDENTIALS = { email: VALID_EMAIL, password: VALID_PASSWORD };
