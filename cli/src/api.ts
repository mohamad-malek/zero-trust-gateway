import { request } from 'node:https';
import { CliError, EXIT } from './contract.js';

const MAX_RESPONSE = 1024 * 1024;
type Route = '/auth/login' | '/servers' | '/access/requests';

export class ApiClient {
  constructor(
    private readonly origin: string,
    private readonly ca: Buffer,
    private readonly stop: AbortSignal,
  ) {}

  async call(route: Route, body?: object, token?: string): Promise<unknown> {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload));
    }
    if (token) headers.Authorization = `Bearer ${token}`;

    return new Promise((resolve, reject) => {
      const req = request(new URL('/api/v1' + route, this.origin), {
        method: payload === undefined ? 'GET' : 'POST',
        headers,
        ca: this.ca,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        agent: false,
        signal: AbortSignal.any([this.stop, AbortSignal.timeout(20_000)]),
      }, (res) => {
        const status = res.statusCode;
        if (status !== (route === '/access/requests' ? 201 : 200)) {
          res.destroy();
          const denied = status === 401 || (route === '/access/requests' && (status === 403 || status === 404));
          reject(denied
            ? new CliError(status === 401
                ? (route === '/auth/login' ? 'Login refused.' : 'Authentication refused. Run gw login.')
                : 'Access refused.', EXIT.denied)
            : new CliError(status === 429 ? 'Too many attempts. Try again later.' : 'Gateway API request failed.'));
          return;
        }
        if (!/^application\/json(?:\s*;|$)/i.test(res.headers['content-type'] ?? '')) {
          res.destroy();
          reject(new CliError('Invalid Gateway API response.'));
          return;
        }
        void (async () => {
          const chunks: Buffer[] = [];
          let length = 0;
          for await (const chunk of res as AsyncIterable<Buffer>) {
            length += chunk.length;
            if (length > MAX_RESPONSE) throw new Error('Response too large');
            chunks.push(chunk);
          }
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown);
        })().catch(() => reject(new CliError('Invalid or incomplete Gateway API response.')));
      });
      req.on('error', () => reject(new CliError('Could not complete the verified HTTPS request.')));
      req.end(payload);
    });
  }
}
