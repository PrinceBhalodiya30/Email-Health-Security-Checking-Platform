import express from 'express';
import request from 'supertest';
import { buildApiHelmetMiddleware } from './main';

function createTestApp(nodeEnv: string) {
  const app = express();
  app.disable('x-powered-by');
  app.use(buildApiHelmetMiddleware(nodeEnv));
  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
  app.get('/api/docs', (_req, res) => res.send('<html>Swagger</html>'));
  return app;
}

describe('Item 3: API HTTP security headers (Helmet)', () => {
  it('sets strict headers without HSTS in development and relaxes CSP on /api/docs', async () => {
    const app = createTestApp('development');

    const apiRes = await request(app).get('/api/health').expect(200);
    expect(apiRes.headers['x-content-type-options']).toBe('nosniff');
    expect(apiRes.headers['referrer-policy']).toBe('no-referrer');
    expect(apiRes.headers['x-frame-options']).toBe('DENY');
    expect(apiRes.headers['x-powered-by']).toBeUndefined();
    expect(apiRes.headers['strict-transport-security']).toBeUndefined();
    expect(apiRes.headers['content-security-policy']).toContain(
      "default-src 'none'",
    );
    expect(apiRes.headers['content-security-policy']).toContain(
      "frame-ancestors 'none'",
    );

    const docsRes = await request(app).get('/api/docs').expect(200);
    expect(docsRes.headers['content-security-policy']).toContain(
      "script-src 'self' 'unsafe-inline'",
    );
  });

  it('enables HSTS (180 days, no includeSubDomains, no preload) and strict CSP in production', async () => {
    const app = createTestApp('production');

    const res = await request(app).get('/api/health').expect(200);
    expect(res.headers['strict-transport-security']).toBe('max-age=15552000');
    expect(res.headers['strict-transport-security']).not.toContain(
      'includeSubDomains',
    );
    expect(res.headers['strict-transport-security']).not.toContain('preload');
    expect(res.headers['content-security-policy']).toContain(
      "default-src 'none'",
    );
  });
});
