import { buildSecurityHeaders } from '../../next.config';

describe('Item 3: Frontend Next.js security headers', () => {
  it('omits HSTS in development and sets Content-Security-Policy-Report-Only with API origin', () => {
    const headers = buildSecurityHeaders(
      'development',
      'https://api.example.com/api',
    );
    const map = new Map(headers.map((h) => [h.key, h.value]));

    expect(map.get('X-Content-Type-Options')).toBe('nosniff');
    expect(map.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');
    expect(map.get('X-Frame-Options')).toBe('DENY');
    expect(map.get('Permissions-Policy')).toBe(
      'camera=(), microphone=(), geolocation=()',
    );
    expect(map.get('Strict-Transport-Security')).toBeUndefined();

    const csp = map.get('Content-Security-Policy-Report-Only');
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("connect-src 'self' https://api.example.com");
    expect(csp).toContain("frame-ancestors 'none'");
  });

  it('includes HSTS max-age=15552000 (no includeSubDomains/preload) in production', () => {
    const headers = buildSecurityHeaders(
      'production',
      'https://api.example.com/api',
    );
    const map = new Map(headers.map((h) => [h.key, h.value]));

    expect(map.get('Strict-Transport-Security')).toBe('max-age=15552000');
  });
});
