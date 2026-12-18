import express from 'express';
import { z } from 'zod';
import crypto from 'crypto';
import path from 'path';
import { mkdirSync, existsSync, writeFileSync, readFileSync } from 'fs';
import cookieParser from 'cookie-parser';

type User = {
  sub: string;
  [key: string]: unknown;
};

export type Options = {
  issuer: string;
  /**
   * Base URL the browser uses to reach this server, if it differs from the issuer (e.g. in Docker Compose).
   * Used for the authorization and logout endpoints in the discovery document. Defaults to the issuer.
   */
  publicUrl?: string;
  users: User[];
  baseClaims?: {
    [key: string]: unknown;
  };
  scopes?: {
    [key: string]: string[];
  };
  tokenExpiration?: number;
  /** Refresh token lifetime in seconds */
  refreshTokenExpiration?: number;
  /**
   * When refresh tokens are issued: only if `offline_access` is requested (default),
   * or always (like providers that decide based on the client's grant types, e.g. Cloud Foundry UAA)
   */
  refreshTokens?: 'offline_access' | 'always';
  /** Whether each refresh token can only be used once and is replaced on refresh. Defaults to `true`. */
  rotateRefreshTokens?: boolean;
  keys?: {
    publicKey: string;
    privateKey: string;
  };
  logger?: {
    log: (...args: any[]) => void;
  };
};

type AuthParams = {
  client_id: string;
  redirect_uri: string;
  response_type: string;
  scope: string;
  state?: string;
  nonce?: string;
  code_challenge?: string;
  code_challenge_method?: string;
};

type Grant = {
  sub: string;
  client_id: string;
  scope: string;
};

// Cookies are shared between all ports on localhost, so the name must not clash with the app under development
const SESSION_COOKIE = 'oidc_mock_sid';

// Basic PEM format regex (very permissive)
const pemRegex = /-----BEGIN ([A-Z ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END \1-----/;

const oidcMockServerMiddleware = ({
  issuer,
  publicUrl = issuer,
  tokenExpiration = 3600,
  refreshTokenExpiration = 30 * 24 * 3600,
  refreshTokens: refreshTokenIssuing = 'offline_access',
  rotateRefreshTokens = true,
  users,
  baseClaims,
  scopes,
  keys,
  logger = console,
}: Options) => {
  /**
   * Create JSON Web Key Set (JWKS) for the public key
   */
  function createJwks(publicKey: crypto.KeyObject, kid: string): { keys: crypto.JsonWebKey[] } {
    const publicJwk = publicKey.export({ format: 'jwk' });
    return {
      keys: [{ ...publicJwk, alg: 'RS256', use: 'sig', kid }],
    };
  }

  /**
   * Derive the key ID from the key itself (RFC 7638 thumbprint), so that clients
   * with a cached JWKS notice when the key pair has changed
   */
  function createKeyId(publicKey: crypto.KeyObject): string {
    const { e, kty, n } = publicKey.export({ format: 'jwk' });
    return base64urlEncode(crypto.createHash('sha256').update(JSON.stringify({ e, kty, n })).digest());
  }

  /**
   * Creates crypto.KeyObject instances for public and private keys.
   * If keys are provided, they are used; otherwise, a new key pair is generated and saved to disk.
   * @param keys
   * @returns
   */
  function resolveKeyObjects(keys?: { publicKey: string; privateKey: string }): {
    publicKey: crypto.KeyObject;
    privateKey: crypto.KeyObject;
  } {
    if (!keys) {
      logger.log('No keys provided in config, falling back to generating new key pair or loading from disk');
      return loadOrGenerateKeyPair();
    }

    logger.log('Creating key objects from provided PEM strings');
    const publicKey = crypto.createPublicKey({
      key: keys.publicKey,
      format: 'pem',
    });
    const privateKey = crypto.createPrivateKey({
      key: keys.privateKey,
      format: 'pem',
    });
    return { publicKey, privateKey };
  }

  /**
   * Generate or load from disk RSA key pair for signing tokens
   */
  function loadOrGenerateKeyPair(): { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject } {
    const dir = path.resolve(__dirname, '.keys');
    const publicKeyPath = path.join(dir, 'public.pem');
    const privateKeyPath = path.join(dir, 'private.pem');

    // Generate new key pair if not found
    if (!existsSync(privateKeyPath) || !existsSync(publicKeyPath)) {
      logger.log('No existing key pair found on disk, generating new key pair');
      if (!existsSync(dir)) mkdirSync(dir);

      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
      });
      writeFileSync(publicKeyPath, publicKey.export({ format: 'pem', type: 'spki' }));
      writeFileSync(privateKeyPath, privateKey.export({ format: 'pem', type: 'pkcs8' }));
      return { publicKey, privateKey };
    }

    logger.log('Found existing key pair, loading from disk');

    // Load existing key pair from disk
    return {
      privateKey: crypto.createPrivateKey({
        key: readFileSync(privateKeyPath, 'utf-8'),
        format: 'pem',
      }),
      publicKey: crypto.createPublicKey({
        key: readFileSync(publicKeyPath, 'utf-8'),
        format: 'pem',
      }),
    };
  }

  /**
   * Base64 URL encode a Buffer
   * @param input The input buffer to encode
   * @returns Base64 URL encoded string
   */
  function base64urlEncode(input: Buffer): string {
    return input.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  /**
   * Base64 URL decode a string
   * @param input The input string to decode
   * @returns Decoded buffer
   */
  function base64urlDecode(input: string): string {
    const padding = '='.repeat((4 - (input.length % 4)) % 4);
    const base64 = input.replace(/-/g, '+').replace(/_/g, '/') + padding;
    return Buffer.from(base64, 'base64').toString('utf-8');
  }

  /**
   * Decode a JWT token and return its header and payload
   * This function assumes the JWT is well-formed and does not perform signature verification.
   * It is intended for use in a mock server context where the signature is not verified.
   * @param token The JWT token to decode
   * @returns The decoded header and payload
   */
  const decodeJwt = (token: string) => {
    const [headerEncoded, payloadEncoded] = token.split('.');

    // Decode and parse the header
    const header = JSON.parse(base64urlDecode(headerEncoded));

    // Decode and parse the payload
    const payload = JSON.parse(base64urlDecode(payloadEncoded));

    return { header, payload };
  };

  /**
   * Sign a JWT token with the given payload and private key
   * @param payload
   * @param privateKey
   * @param options
   * @returns Signed JWT token as string
   */
  function signJwt(payload: object, privateKey: crypto.KeyObject, options: { algorithm: string; keyid: string }) {
    const header = {
      alg: options.algorithm,
      typ: 'JWT',
      kid: options.keyid,
    };

    const headerEncoded = base64urlEncode(Buffer.from(JSON.stringify(header)));
    const payloadEncoded = base64urlEncode(Buffer.from(JSON.stringify(payload)));

    const dataToSign = `${headerEncoded}.${payloadEncoded}`;
    const signature = crypto.sign('sha256', Buffer.from(dataToSign), privateKey);

    return `${dataToSign}.${base64urlEncode(signature)}`;
  }

  /**
   * Validate the query parameters for the authorization request.
   * `state`, `nonce` and PKCE are optional, since not every client sends them.
   * @param query
   * @returns The validated parameters, or a description of what is wrong with the request
   */
  function parseAuthParams(query: Record<string, unknown>): { params: AuthParams } | { error: string } {
    const get = (name: string) => query[name]?.toString() || undefined;

    const missing = ['client_id', 'redirect_uri', 'response_type', 'scope'].filter(name => !get(name));
    if (missing.length > 0) {
      return { error: `Missing required parameter(s): ${missing.join(', ')}` };
    }

    const redirect_uri = get('redirect_uri')!;
    if (!URL.canParse(redirect_uri)) {
      return { error: `redirect_uri is not an absolute URL: ${redirect_uri}` };
    }

    const code_challenge = get('code_challenge');
    let code_challenge_method = get('code_challenge_method');
    if (code_challenge) {
      code_challenge_method ??= 'plain'; // Default per RFC 7636
      if (!['S256', 'plain'].includes(code_challenge_method)) {
        return { error: `Unsupported code_challenge_method: ${code_challenge_method}` };
      }
    } else if (code_challenge_method) {
      return { error: 'code_challenge_method was sent without code_challenge' };
    }

    return {
      params: {
        client_id: get('client_id')!,
        redirect_uri,
        response_type: get('response_type')!,
        scope: get('scope')!,
        state: get('state'),
        nonce: get('nonce'),
        code_challenge,
        code_challenge_method,
      },
    };
  }

  logger.log('Initializing OIDC mock server middleware');
  try {
    z.object({
      issuer: z.string().url(),
      publicUrl: z.string().url(),
      users: z.array(z.object({ sub: z.string() })),
      baseClaims: z.object({}).optional(),
      scopes: z.record(z.string(), z.array(z.string())).optional(),
      tokenExpiration: z.number(),
      refreshTokenExpiration: z.number(),
      refreshTokens: z.enum(['offline_access', 'always']),
      rotateRefreshTokens: z.boolean(),
      keys: z
        .object({
          publicKey: z.string().refine(val => pemRegex.test(val), { message: 'Invalid public key PEM format' }),
          privateKey: z.string().refine(val => pemRegex.test(val), { message: 'Invalid private key PEM format' }),
        })
        .optional(),
    }).parse({
      issuer,
      publicUrl,
      users,
      baseClaims,
      scopes,
      tokenExpiration,
      refreshTokenExpiration,
      refreshTokens: refreshTokenIssuing,
      rotateRefreshTokens,
      keys,
    });
  } catch (error) {
    if (error instanceof z.ZodError) {
      const formattedErrors = error.issues.map(err => `${err.path.join('.')}: ${err.message}`).join(', ');
      throw new Error(`Invalid configuration: ${formattedErrors}`);
    }
    throw error;
  }

  const router = express.Router();
  const { publicKey, privateKey } = resolveKeyObjects(keys);
  const kid = createKeyId(publicKey);
  const jwks = createJwks(publicKey, kid);
  const issuerBase = issuer.replace(/\/+$/, '');
  const publicBase = publicUrl.replace(/\/+$/, '');
  const userSessions = new Set<string>();
  const authCodes = new Map<string, AuthParams & { sub: string }>();
  const refreshTokens = new Map<string, Grant & { expiresAt: number }>();

  /**
   * Create an authorization code and send the browser back to the client with it
   */
  function redirectWithCode(res: express.Response, params: AuthParams, sub: string): void {
    const code = crypto.randomUUID();
    authCodes.set(code, { ...params, sub });

    const url = new URL(params.redirect_uri);
    url.searchParams.set('code', code);
    if (params.state) url.searchParams.set('state', params.state);
    res.redirect(url.toString());
  }

  function sendTokenError(res: express.Response, error: string, description: string): void {
    res.status(400).json({ error, error_description: description });
  }

  /**
   * Sign and send the tokens for a grant
   * @param grant The user, client and originally granted scope
   * @param options.scope Scope for the new tokens, if narrower than the granted scope
   * @param options.refreshToken Refresh token to send back instead of issuing a new one
   */
  function sendTokens(
    res: express.Response,
    grant: Grant,
    options: { scope?: string; nonce?: string; refreshToken?: string } = {},
  ): void {
    const user = users.find(u => u.sub === grant.sub);
    if (!user) {
      sendTokenError(res, 'invalid_grant', `User with sub ${grant.sub} does not exist.`);
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    const requiredClaims = {
      sub: user.sub,
      iss: issuer,
      aud: grant.client_id,
      exp: now + tokenExpiration,
      iat: now,
      nonce: options.nonce,
    };

    const attributes: Record<string, unknown> = {
      ...baseClaims,
      ...user,
    };

    const requestedClaims: Record<string, unknown> = {};
    for (const scope of (options.scope ?? grant.scope).split(' ')) {
      for (const claim of scopes?.[scope] ?? []) {
        requestedClaims[claim] = attributes[claim];
      }
    }

    const token = signJwt({ ...requiredClaims, ...requestedClaims }, privateKey, { algorithm: 'RS256', keyid: kid });

    let refreshToken = options.refreshToken;
    if (!refreshToken && (refreshTokenIssuing === 'always' || grant.scope.split(' ').includes('offline_access'))) {
      refreshToken = crypto.randomUUID();
      refreshTokens.set(refreshToken, {
        sub: grant.sub,
        client_id: grant.client_id,
        scope: grant.scope,
        expiresAt: Date.now() + refreshTokenExpiration * 1000,
      });
    }

    res.set('Cache-Control', 'no-store').json({
      access_token: token,
      id_token: token,
      refresh_token: refreshToken,
      token_type: 'Bearer',
      expires_in: tokenExpiration,
    });
  }

  router.use(express.urlencoded({ extended: true }));
  router.use(express.json());
  router.use(cookieParser());

  // Allow browser apps on other origins to call the endpoints that are used via fetch.
  // Limited to these paths so that other routes of a host app are not affected.
  router.all(['/.well-known/openid-configuration', '/token_keys', '/oauth/token', '/userinfo'], (req, res, next) => {
    res.set('Access-Control-Allow-Origin', '*');
    if (req.method !== 'OPTIONS') {
      next();
      return;
    }
    res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.set('Access-Control-Allow-Headers', req.get('Access-Control-Request-Headers') || 'Authorization, Content-Type');
    res.sendStatus(204);
  });

  router.get('/users', (req, res) => {
    res.json(users);
  });

  router.get('/oauth/authorize', (req, res) => {
    const result = parseAuthParams(req.query);
    if ('error' in result) {
      res.status(400).json({ error: 'invalid_request', error_description: result.error });
      return;
    }

    const sid = req.cookies[SESSION_COOKIE] as string | undefined;
    const hasSession = sid ? userSessions.has(sid) : false;

    // Show login form if no session exists
    if (!hasSession) {
      const query = new URLSearchParams(req.query as any).toString();
      res.send(`
            <div style="display: flex; flex-direction: column; align-items: center; height: 100vh; justify-content: center;">
              <form method="POST" action="../login?${query}">
                <input name="username" autofocus placeholder="Username (sub)" required />
                <button type="submit">Login</button>
              </form>
              <a target="_blank" href="../users">View available users</a>
            </div>
          `);
      return;
    }

    redirectWithCode(res, result.params, sid!);
  });

  router.post('/login', (req, res) => {
    const { username } = req.body;
    if (!username || !users.some(user => user.sub === username)) {
      res.status(400).send(`
            <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh;">
              <h2>Invalid login credentials</h2>
              <a href="javascript:history.back()">Go back</a>
            </div>
          `);
      return;
    }

    const result = parseAuthParams(req.query);
    if ('error' in result) {
      res.status(400).json({ error: 'invalid_request', error_description: result.error });
      return;
    }

    userSessions.add(username);
    res.cookie(SESSION_COOKIE, username, { httpOnly: true });
    redirectWithCode(res, result.params, username);
  });

  function handleAuthorizationCodeGrant(body: Record<string, any>, res: express.Response): void {
    const { code, code_verifier } = body;
    const auth = authCodes.get(code);
    if (!auth) {
      sendTokenError(res, 'invalid_grant', 'Invalid code');
      return;
    }
    authCodes.delete(code);

    // Only clients that started the flow with PKCE have to complete it
    if (auth.code_challenge) {
      if (typeof code_verifier !== 'string') {
        sendTokenError(res, 'invalid_grant', 'Missing code_verifier');
        return;
      }
      const expected =
        auth.code_challenge_method === 'S256'
          ? base64urlEncode(crypto.createHash('sha256').update(code_verifier).digest())
          : code_verifier;
      if (expected !== auth.code_challenge) {
        sendTokenError(res, 'invalid_grant', 'Invalid code_verifier');
        return;
      }
    }

    sendTokens(res, auth, { nonce: auth.nonce });
  }

  /**
   * Refresh tokens are rotated by default: each one can be used once and is replaced by the one in the response.
   * Without rotation the same refresh token is returned and stays valid until it expires.
   */
  function handleRefreshTokenGrant(body: Record<string, any>, res: express.Response): void {
    const { refresh_token, scope } = body;
    const grant = refreshTokens.get(refresh_token);
    if (!grant) {
      sendTokenError(res, 'invalid_grant', 'Unknown or already used refresh_token');
      return;
    }
    if (Date.now() >= grant.expiresAt) {
      refreshTokens.delete(refresh_token);
      sendTokenError(res, 'invalid_grant', 'Expired refresh_token');
      return;
    }

    const requestedScope = typeof scope === 'string' && scope ? scope : undefined;
    const grantedScopes = grant.scope.split(' ');
    const notGranted = requestedScope?.split(' ').filter(s => !grantedScopes.includes(s)) ?? [];
    if (notGranted.length > 0) {
      sendTokenError(res, 'invalid_scope', `Scope(s) not originally granted: ${notGranted.join(', ')}`);
      return;
    }

    if (!rotateRefreshTokens) {
      sendTokens(res, grant, { scope: requestedScope, refreshToken: refresh_token });
      return;
    }
    refreshTokens.delete(refresh_token);
    sendTokens(res, grant, { scope: requestedScope });
  }

  router.post('/oauth/token', (req, res) => {
    const body = req.body ?? {};
    // Requests without a grant_type are treated as an authorization code exchange
    const grantType = body.grant_type ?? 'authorization_code';

    if (grantType === 'authorization_code') {
      handleAuthorizationCodeGrant(body, res);
    } else if (grantType === 'refresh_token') {
      handleRefreshTokenGrant(body, res);
    } else {
      sendTokenError(res, 'unsupported_grant_type', `Unsupported grant_type: ${grantType}`);
    }
  });

  // Userinfo endpoint: returns user information based on the provided token
  router.get('/userinfo', (req, res) => {
    const token = (req.headers.authorization || '').split(' ')[1];
    if (!token) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }

    try {
      const decoded = decodeJwt(token);
      const { sub } = decoded.payload;
      const user = users.find(u => u.sub === sub);
      if (!user) {
        res.status(500).json({ error: `User with sub ${sub} does not exist.` });
        return;
      }
      res.json({ ...baseClaims, ...user });
    } catch {
      res.status(401).json({ error: 'Invalid token' });
    }
  });

  // OpenID configuration endpoint: Provides metadata about the OIDC provider
  router.get('/.well-known/openid-configuration', (_, res) => {
    res.json({
      issuer,
      authorization_endpoint: `${publicBase}/oauth/authorize`,
      token_endpoint: `${issuerBase}/oauth/token`,
      userinfo_endpoint: `${issuerBase}/userinfo`,
      jwks_uri: `${issuerBase}/token_keys`,
      end_session_endpoint: `${publicBase}/logout`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: Array.from(new Set(['openid', 'offline_access', ...Object.keys(scopes || {})])),
      code_challenge_methods_supported: ['S256', 'plain'],
    });
  });

  // JWKS endpoint: Returns the public key in JWKS format
  router.get('/token_keys', (_, res) => {
    res.json(jwks);
  });

  /**
   * RP-Initiated Logout (End Session) endpoint
   * Supports GET and POST. Parameters:
   * - id_token_hint (optional): Used to identify the session subject (sub)
   * - post_logout_redirect_uri (optional): Where to redirect after logout
   * - state (optional): Opaque value to be included in the redirect
   */
  const endSessionHandler = (req: express.Request, res: express.Response): void => {
    const method = req.method.toUpperCase();
    const params = method === 'GET' ? (req.query as Record<string, any>) : (req.body as Record<string, any>);

    const idTokenHint = typeof params.id_token_hint === 'string' ? params.id_token_hint : undefined;
    const postLogoutRedirectUri =
      typeof params.post_logout_redirect_uri === 'string' ? params.post_logout_redirect_uri : undefined;
    const state = typeof params.state === 'string' ? params.state : undefined;

    // Best-effort session identification and cleanup
    let sid = (req.cookies[SESSION_COOKIE] as string | undefined) || undefined;
    if (!sid && idTokenHint) {
      try {
        const { payload } = decodeJwt(idTokenHint);
        if (payload && typeof payload.sub === 'string') {
          sid = payload.sub;
        }
      } catch {
        // Per RP-Initiated Logout, treat malformed id_token_hint as invalid request (simple handling)
        res.status(400).json({ error: 'invalid_request', error_description: 'Invalid id_token_hint' });
        return;
      }
    }

    if (sid) {
      userSessions.delete(sid);
    }

    // Clear the session cookie regardless
    res.clearCookie(SESSION_COOKIE);

    if (postLogoutRedirectUri) {
      const url = new URL(postLogoutRedirectUri, postLogoutRedirectUri);
      if (state) url.searchParams.set('state', state);
      res.redirect(url.toString());
      return;
    }

    // Fallback simple page
    res.send(`
      <div>
        <h2>Logged out</h2>
        <a href="/">Continue</a>
      </div>
    `);
  };

  router.get('/logout', endSessionHandler);
  router.post('/logout', endSessionHandler);

  logger.log('OIDC mock server middleware initialized successfully');

  return router;
};

export default oidcMockServerMiddleware;
