// Synthetic HTTPS OIDC provider shared by the loopback and Kubernetes labs.
// The fixture header here selects a fixture identity, not an application
// principal. This provider and its signing key are never used outside tests.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:https';

export const clientId = 'smoke-console';

export function oidcFixture(tls, issuerUrl, origin) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'fixture-1', key_ops: ['verify'] };
  const codes = new Map();
  const identities = new Map([
    ['reviewer1', { sub: 'reviewer1', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
    ['reviewer2', { sub: 'reviewer2', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
    ['admin-mfa', { sub: 'admin', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
    ['admin-basic', { sub: 'admin', roles: ['workspace-access', 'workspace-admin'], mfa: false }],
    ['member-mfa', { sub: 'member', roles: ['workspace-access'], mfa: true }],
    ['member-basic', { sub: 'member', roles: ['workspace-access'], mfa: false }],
    ['member-disabled', { sub: 'disabled-member', roles: ['workspace-access'], mfa: false }],
    ['member-logout', { sub: 'logout-member', roles: ['workspace-access'], mfa: false }],
    ['admin-unadmitted', { sub: 'unadmitted-admin', roles: ['workspace-admin'], mfa: true }],
    ...Array.from({ length: 3 }, (_, i) => ['load-' + i, { sub: 'load-' + i, roles: ['workspace-access'], mfa: false }]),
  ]);
  return createServer(tls, (req, res) => {
    const issuer = issuerUrl();
    const url = new URL(req.url, issuer);
    function endJson(code, body) {
      res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    }
    if (req.method === 'GET' && url.pathname === '/test/.well-known/openid-configuration') {
      return endJson(200, {
        issuer: issuer.href, authorization_endpoint: issuer.origin + '/authorize', token_endpoint: issuer.origin + '/token',
        jwks_uri: issuer.origin + '/jwks', authorization_response_iss_parameter_supported: true,
        id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
      });
    }
    if (req.method === 'GET' && url.pathname === '/jwks') return endJson(200, { keys: [jwk] });
    if (req.method === 'GET' && url.pathname === '/authorize') {
      const query = url.searchParams;
      const identity = identities.get(req.headers['x-fixture-identity']);
      if (!identity || query.get('client_id') !== clientId || query.get('response_type') !== 'code'
          || query.get('redirect_uri') !== origin + '/auth/oidc/callback' || query.get('code_challenge_method') !== 'S256'
          || !query.has('nonce') || !query.has('state') || !query.has('code_challenge')) {
        return endJson(400, { error: 'invalid_fixture_request' });
      }
      const code = randomBytes(32).toString('base64url');
      codes.set(code, { identity, nonce: query.get('nonce'), challenge: query.get('code_challenge') });
      const callback = new URL('/auth/oidc/callback', origin);
      callback.searchParams.set('code', code);
      callback.searchParams.set('state', query.get('state'));
      callback.searchParams.set('iss', issuer.href);
      res.writeHead(302, { Location: callback.href, 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (req.method === 'POST' && url.pathname === '/token') {
      let body = '';
      req.setEncoding('utf8');
      req.on('data', chunk => { body += chunk; if (body.length > 8192) req.destroy(); });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const code = params.get('code');
        const fixture = codes.get(code);
        codes.delete(code);
        if (!fixture || params.get('client_id') !== clientId || params.get('grant_type') !== 'authorization_code'
            || params.get('redirect_uri') !== origin + '/auth/oidc/callback'
            || createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url') !== fixture.challenge) {
          return endJson(400, { error: 'invalid_grant' });
        }
        const now = Math.floor(Date.now() / 1000);
        const claims = {
          iss: issuer.href, sub: fixture.identity.sub, aud: clientId, iat: now, exp: now + 300, nonce: fixture.nonce,
          name: fixture.identity.sub === 'admin' ? 'Smoke Admin' : 'Smoke Member', sinete_roles: fixture.identity.roles,
        };
        if (fixture.identity.mfa) {
          claims.acr = 'fixture-mfa';
          claims.auth_time = now;
        }
        const encoded = value => Buffer.from(JSON.stringify(value)).toString('base64url');
        const data = encoded({ alg: 'RS256', typ: 'JWT', kid: jwk.kid }) + '.' + encoded(claims);
        return endJson(200, { id_token: data + '.' + sign('RSA-SHA256', Buffer.from(data), privateKey).toString('base64url') });
      });
      return;
    }
    return endJson(404, { error: 'unknown_fixture_endpoint' });
  });
}
