import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, test, type TestContext } from 'node:test';
import express from 'express';
import { oidcMockServerMiddleware, type Options } from '../src';

const REDIRECT_URI = 'http://app.test/cb';
const VERIFIER = 'verifier-verifier-verifier-verifier-verifier';
const S256 = crypto.createHash('sha256').update(VERIFIER).digest('base64url');

function generateKeys() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

const keys = generateKeys();

async function start(t: TestContext, options: Partial<Options> = {}): Promise<string> {
  const app = express();
  app.use(
    oidcMockServerMiddleware({
      issuer: 'http://issuer.test',
      users: [{ sub: 'user1', email: 'user1@example.com', name: 'User One' }],
      scopes: { email: ['email'], profile: ['name'] },
      keys,
      logger: { log: () => {} },
      ...options,
    }),
  );
  const server = app.listen(0);
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return `http://localhost:${(server.address() as AddressInfo).port}`;
}

function login(base: string, params: Record<string, string> = {}) {
  const query = new URLSearchParams({
    client_id: 'client',
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid',
    ...params,
  });
  return fetch(`${base}/login?${query}`, {
    method: 'POST',
    body: new URLSearchParams({ username: 'user1' }),
    redirect: 'manual',
  });
}

async function getCode(base: string, params: Record<string, string> = {}): Promise<string> {
  const res = await login(base, params);
  assert.equal(res.status, 302);
  return new URL(res.headers.get('location')!).searchParams.get('code')!;
}

async function token(base: string, params: Record<string, string>) {
  const res = await fetch(`${base}/oauth/token`, { method: 'POST', body: new URLSearchParams(params) });
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

const exchange = (base: string, code: string, params: Record<string, string> = {}) =>
  token(base, { grant_type: 'authorization_code', code, ...params });
const refresh = (base: string, refresh_token: string, params: Record<string, string> = {}) =>
  token(base, { grant_type: 'refresh_token', refresh_token, ...params });
const claims = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());

test('redirect keeps the existing query of redirect_uri and escapes state', async t => {
  const base = await start(t);
  const state = 'a+b&c=d/é';
  const res = await login(base, { redirect_uri: `${REDIRECT_URI}?tenant=1`, state });
  const url = new URL(res.headers.get('location')!);
  assert.equal(url.searchParams.get('tenant'), '1');
  assert.equal(url.searchParams.get('state'), state);
  assert.ok(url.searchParams.get('code'));
});

test('an existing session skips the login form, and does not use a cookie named sid', async t => {
  const base = await start(t);
  const cookie = (await login(base)).headers.get('set-cookie')!.split(';')[0];
  assert.equal(cookie, 'oidc_mock_sid=user1');
  const query = new URLSearchParams({
    client_id: 'client',
    redirect_uri: `${REDIRECT_URI}?tenant=1`,
    response_type: 'code',
    scope: 'openid',
    state: 'a&b',
  });
  const res = await fetch(`${base}/oauth/authorize?${query}`, { headers: { cookie }, redirect: 'manual' });
  const url = new URL(res.headers.get('location')!);
  assert.equal(url.searchParams.get('tenant'), '1');
  assert.equal(url.searchParams.get('state'), 'a&b');
});

test('tokens verify against the JWKS, and the key ID follows the key', async t => {
  const base = await start(t);
  const jwks: any = await (await fetch(`${base}/token_keys`)).json();
  const { body } = await exchange(base, await getCode(base));
  const [header, payload, signature] = body.id_token.split('.');
  assert.equal(JSON.parse(Buffer.from(header, 'base64url').toString()).kid, jwks.keys[0].kid);
  const key = crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' });
  assert.ok(crypto.verify('sha256', Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url')));

  const other = await start(t, { keys: generateKeys() });
  const otherJwks: any = await (await fetch(`${other}/token_keys`)).json();
  assert.notEqual(otherJwks.keys[0].kid, jwks.keys[0].kid);
});

test('invalid keys and expirations are rejected at startup', () => {
  const options: Options = { issuer: 'http://issuer.test', users: [], logger: { log: () => {} } };
  assert.throws(
    () => oidcMockServerMiddleware({ ...options, keys: { publicKey: 'x', privateKey: 'y' } }),
    /Invalid public key PEM format/,
  );
  assert.throws(() => oidcMockServerMiddleware({ ...options, keys, tokenExpiration: '1h' as any }), /tokenExpiration/);
});

test('state, nonce and PKCE are optional', async t => {
  const base = await start(t);
  const url = new URL((await login(base)).headers.get('location')!);
  assert.equal(url.searchParams.has('state'), false);
  const { status, body } = await exchange(base, url.searchParams.get('code')!);
  assert.equal(status, 200);
  assert.equal('nonce' in claims(body.id_token), false);
  assert.equal('refresh_token' in body, false);
});

test('PKCE is enforced when the client uses it', async t => {
  const base = await start(t);
  const pkce = { code_challenge: S256, code_challenge_method: 'S256' };

  assert.equal((await exchange(base, await getCode(base, pkce), { code_verifier: VERIFIER })).status, 200);
  assert.equal(
    (await exchange(base, await getCode(base, { code_challenge: 'x' }), { code_verifier: 'x' })).status,
    200,
  );
  for (const params of [{}, { code_verifier: 'wrong' }] as Record<string, string>[]) {
    const { status, body } = await exchange(base, await getCode(base, pkce), params);
    assert.equal(status, 400);
    assert.equal(body.error, 'invalid_grant');
  }
});

test('invalid authorization requests explain what is wrong', async t => {
  const base = await start(t);
  const res = await fetch(`${base}/oauth/authorize?client_id=client&scope=openid`);
  assert.equal(res.status, 400);
  const body: any = await res.json();
  assert.equal(body.error_description, 'Missing required parameter(s): redirect_uri, response_type');
  assert.equal((await login(base, { redirect_uri: '/cb' })).status, 400);
  assert.equal((await login(base, { code_challenge: 'x', code_challenge_method: 's256' })).status, 400);
});

test('refresh tokens are issued for offline_access and rotated', async t => {
  const base = await start(t);
  const code = await getCode(base, { scope: 'openid email offline_access', nonce: 'n' });
  const first = (await exchange(base, code)).body;
  assert.equal(claims(first.id_token).nonce, 'n');

  const second = await refresh(base, first.refresh_token);
  assert.equal(second.status, 200);
  assert.notEqual(second.body.refresh_token, first.refresh_token);
  const idToken = claims(second.body.id_token);
  assert.equal(idToken.sub, 'user1');
  assert.equal(idToken.aud, 'client');
  assert.equal(idToken.email, 'user1@example.com');
  assert.equal('nonce' in idToken, false);

  const reused = await refresh(base, first.refresh_token);
  assert.equal(reused.status, 400);
  assert.equal(reused.body.error, 'invalid_grant');
  assert.equal((await refresh(base, second.body.refresh_token)).status, 200);
});

test('refresh tokens can be issued without offline_access and reused', async t => {
  const base = await start(t, { refreshTokens: 'always', rotateRefreshTokens: false });
  const first = (await exchange(base, await getCode(base))).body;
  assert.ok(first.refresh_token);

  for (let i = 0; i < 2; i++) {
    const { status, body } = await refresh(base, first.refresh_token);
    assert.equal(status, 200);
    assert.equal(body.refresh_token, first.refresh_token);
  }
});

test('refreshing can narrow the scope but not widen it', async t => {
  const base = await start(t);
  const code = await getCode(base, { scope: 'openid email offline_access' });
  const { body } = await exchange(base, code);

  const widened = await refresh(base, body.refresh_token, { scope: 'openid profile' });
  assert.equal(widened.body.error, 'invalid_scope');

  const narrowed = await refresh(base, body.refresh_token, { scope: 'openid' });
  assert.equal('email' in claims(narrowed.body.id_token), false);

  // The replacement still carries the originally granted scope
  const full = await refresh(base, narrowed.body.refresh_token);
  assert.equal(claims(full.body.id_token).email, 'user1@example.com');
});

test('expired refresh tokens and unknown grant types are rejected', async t => {
  const base = await start(t, { refreshTokenExpiration: 0 });
  const { body } = await exchange(base, await getCode(base, { scope: 'openid offline_access' }));
  assert.equal((await refresh(base, body.refresh_token)).body.error, 'invalid_grant');
  assert.equal((await token(base, { grant_type: 'password' })).body.error, 'unsupported_grant_type');
});

test('endpoints used via fetch support CORS, others do not', async t => {
  const base = await start(t);
  for (const path of ['/.well-known/openid-configuration', '/token_keys', '/oauth/token', '/userinfo']) {
    const res = await fetch(base + path, {
      method: 'OPTIONS',
      headers: { 'Access-Control-Request-Headers': 'authorization,x-custom' },
    });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('access-control-allow-headers'), 'authorization,x-custom');
  }
  // Error responses need the header too, otherwise the browser hides them
  assert.equal((await fetch(`${base}/userinfo`)).headers.get('access-control-allow-origin'), '*');
  assert.equal((await fetch(`${base}/users`)).headers.get('access-control-allow-origin'), null);
});

test('publicUrl only affects the endpoints the browser navigates to', async t => {
  const base = await start(t, { issuer: 'http://oidc-mock:3000', publicUrl: 'http://localhost:3000/' });
  const config: any = await (await fetch(`${base}/.well-known/openid-configuration`)).json();
  assert.equal(config.issuer, 'http://oidc-mock:3000');
  assert.equal(config.authorization_endpoint, 'http://localhost:3000/oauth/authorize');
  assert.equal(config.end_session_endpoint, 'http://localhost:3000/logout');
  assert.equal(config.token_endpoint, 'http://oidc-mock:3000/oauth/token');
  assert.equal(config.jwks_uri, 'http://oidc-mock:3000/token_keys');
});

const tempDir = mkdtempSync(path.join(tmpdir(), 'oidc-mock-'));
after(() => rmSync(tempDir, { recursive: true }));

test('standalone server uses issuer and keys from the config, with env taking precedence', async t => {
  const configPath = path.join(tempDir, 'config.json');
  writeFileSync(configPath, JSON.stringify({ issuer: 'http://config.test', keys, users: [{ sub: 'user1' }] }));

  async function run(port: number, env: Record<string, string>) {
    const child = spawn(process.execPath, ['--import', 'tsx', 'server.ts'], {
      env: { PATH: process.env.PATH, CONFIG_PATH: configPath, PORT: String(port), ...env },
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    t.after(() => child.kill());
    await new Promise<void>((resolve, reject) => {
      child.stdout.on('data', data => String(data).includes('listening') && resolve());
      child.once('exit', code => reject(new Error(`server exited with ${code}`)));
    });
    const get = async (p: string): Promise<any> => (await fetch(`http://localhost:${port}${p}`)).json();
    return { config: await get('/.well-known/openid-configuration'), jwks: await get('/token_keys') };
  }

  const fromConfig = await run(38471, {});
  assert.equal(fromConfig.config.issuer, 'http://config.test');
  assert.equal(fromConfig.jwks.keys[0].n, crypto.createPublicKey(keys.publicKey).export({ format: 'jwk' }).n);

  const host = await run(38472, { HOST: 'http://host.test' });
  assert.equal(host.config.issuer, 'http://host.test:38472');

  const env = await run(38473, {
    ISSUER: 'http://env.test',
    HOST: 'http://host.test',
    PUBLIC_URL: 'http://public.test',
  });
  assert.equal(env.config.issuer, 'http://env.test');
  assert.equal(env.config.authorization_endpoint, 'http://public.test/oauth/authorize');
});
