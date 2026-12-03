// The IP-based development URL opens the console on its registered OIDC origin.
import { createServer } from 'node:http';

const consoleOrigin = 'https://console.localhost:7443';
const destinations = new Map([
  ['/', '/'],
  ['/login', '/'],
  ['/downloads', '/downloads'],
  ['/history', '/history'],
  ['/approvals', '/approvals'],
  ['/certificates', '/certificates'],
  ['/admin/users', '/admin/users'],
]);

createServer((request, response) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Referrer-Policy', 'no-referrer');
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    response.writeHead(405, { Allow: 'GET, HEAD' }).end();
    return;
  }
  const path = request.url.split('?', 1)[0];
  const destination = destinations.get(path);
  if (destination) {
    response.writeHead(302, { Location: consoleOrigin + destination }).end();
    return;
  }
  response.writeHead(path === '/demo' ? 410 : 404, {
    'Content-Type': 'text/plain; charset=utf-8',
  }).end('Abra o console em ' + consoleOrigin + '/login');
}).listen(7453, '0.0.0.0');
