/**
 * `extra_claims_policy` (1.4.0) end to end, through the real OAuth2 flow, with
 * a fake driver standing in for the customer's database.
 *
 * Invented names throughout (CLAUDE.md, rule 1):
 *   webmail-prova   extra_claims_policy optional — a person with no row gets in;
 *   portale-prova   no field, so required — the behaviour of every release
 *                   before 1.4.0, which must not move;
 *   agent-service   the token exchange service of the test harness, whose rule
 *                   accepts subject tokens of both clients.
 *
 *   con.riga        has a row;
 *   senza.riga      exists in the identity provider, has no row.
 *
 * The scenario that matters most is the shared SSO session (section f): a
 * person with no row signs in through the optional client, then the required
 * client reuses the session. No login runs for the second one, and the
 * refusal must still happen — on the authorization endpoint, as access_denied.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import { createCapturingLogger, type CapturingLogger } from '../helpers/captureLogger.js';
import { CUSTOMER_CLAIMS_QUERY, CUSTOMER_CLAIM_NAMES } from '../helpers/claimsQuery.js';
import { FakeSqlDriver } from '../helpers/fakeSqlDriver.js';
import {
  authorizeOnSession,
  decodeJwtPayload,
  discoverFor,
  exchange,
  login,
  LoginRejected,
  tokenRequest,
} from '../helpers/flow.js';
import { startTestServer, type TestServer } from '../helpers/server.js';
import {
  agentClient,
  agentKeys,
  assertion,
  contractRule,
  exchangeFields,
  exchangeRequest,
  type AgentKeys,
} from '../helpers/tokenExchange.js';
import type { SqlRow } from '../../src/sqlcheck/index.js';

const WITH_ROW = { username: 'con.riga', password: 'Con.Riga1' };
const WITHOUT_ROW = { username: 'senza.riga', password: 'Senza.Riga1' };
const ROW: SqlRow = { remoteId: 4217, name: 'Con Riga' };

const API_AUDIENCE = 'https://api.esempio.test';
const CRM = { scope: 'crm', audience: 'crm', grants: ['authorization_code', 'token-exchange'], exchange_scopes: ['llm'] };
const AGENT = { scope: 'agent', audience: 'agent-service', grants: ['authorization_code'] };

const WEBMAIL_REDIRECT = 'http://127.0.0.1:4100/callback';
const PORTALE_REDIRECT = 'http://127.0.0.1:4101/callback';
const WEBMAIL = {
  client_id: 'webmail-prova',
  application_type: 'web',
  redirect_uris: [WEBMAIL_REDIRECT],
  scope: 'openid agent',
  extra_claims_policy: 'optional',
};
const PORTALE = {
  client_id: 'portale-prova',
  application_type: 'web',
  redirect_uris: [PORTALE_REDIRECT],
  scope: 'openid agent',
};

let keys: AgentKeys;
beforeAll(async () => {
  keys = await agentKeys('agent-claims-policy');
});

interface Started {
  s: TestServer;
  driver: FakeSqlDriver;
  capture: CapturingLogger;
}

const running: TestServer[] = [];
afterEach(async () => {
  while (running.length > 0) await running.pop()!.close();
});

async function server(): Promise<Started> {
  const driver = new FakeSqlDriver({ rows: new Map([[WITH_ROW.username, [ROW]]]) });
  const capture = createCapturingLogger();
  const s = await startTestServer({
    users: [WITH_ROW, WITHOUT_ROW],
    logger: capture.logger,
    sqlDriver: driver,
    env: {
      CLAIMS_SQL_ENABLED: 'true',
      SQL_DRIVER: 'mysql',
      SQL_CONNECTION_STRING: 'mysql://user:pw@127.0.0.1:3306/esempio',
      CLAIMS_SQL_QUERY: CUSTOMER_CLAIMS_QUERY,
      SQL_TIMEOUT_MS: '2000',
      API_AUDIENCE,
      DEFAULT_RESOURCE_JSON: JSON.stringify({ scope: 'api', grants: ['client_credentials'] }),
      RESOURCE_SERVERS_JSON: JSON.stringify([CRM, AGENT]),
      CLIENTS_JSON: JSON.stringify([
        WEBMAIL,
        PORTALE,
        agentClient([keys.publicJwk], [contractRule(['webmail-prova', 'portale-prova'])]),
      ]),
    },
  });
  running.push(s);
  return { s, driver, capture };
}

async function refresh(s: TestServer, clientId: string, refreshToken: string) {
  return tokenRequest(s, { client_id: clientId, grant_type: 'refresh_token', refresh_token: refreshToken });
}

function expectNoExtraClaims(payload: Record<string, unknown>): void {
  for (const name of CUSTOMER_CLAIM_NAMES) {
    // The key itself is absent: not null, not "", not undefined-but-present.
    expect(Object.keys(payload)).not.toContain(name);
  }
}

function allowedLines(capture: CapturingLogger) {
  return capture.records.filter((record) => record.event === 'extra_claims_missing_allowed');
}

// ---------------------------------------------------------------------------
describe('a. the optional client, a person with no row', () => {
  it('signs in; id token, access token and userinfo carry no extra claim, and nothing is null', async () => {
    const { s } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(
      webmail,
      await login(s, webmail, { ...WITHOUT_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }),
    );

    const idToken = decodeJwtPayload(tokens.id_token!);
    expect(idToken).toMatchObject({ sub: WITHOUT_ROW.username, preferred_username: WITHOUT_ROW.username });
    expectNoExtraClaims(idToken);

    const accessToken = decodeJwtPayload(tokens.access_token);
    expect(accessToken).toMatchObject({ aud: 'agent-service', preferred_username: WITHOUT_ROW.username });
    expectNoExtraClaims(accessToken);
  });

  it('userinfo (opaque access token, no API_AUDIENCE) answers without extra claims', async () => {
    const driver = new FakeSqlDriver({ rows: new Map([[WITH_ROW.username, [ROW]]]) });
    const s = await startTestServer({
      users: [WITH_ROW, WITHOUT_ROW],
      sqlDriver: driver,
      env: {
        CLAIMS_SQL_ENABLED: 'true',
        SQL_DRIVER: 'mysql',
        SQL_CONNECTION_STRING: 'mysql://user:pw@127.0.0.1:3306/esempio',
        CLAIMS_SQL_QUERY: CUSTOMER_CLAIMS_QUERY,
        CLIENTS_JSON: JSON.stringify([{ ...WEBMAIL, scope: 'openid' }]),
      },
    });
    running.push(s);
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT }));
    const response = await fetch(`${s.baseUrl}/me`, { headers: { authorization: `Bearer ${tokens.access_token}` } });
    expect(response.status).toBe(200);
    const userinfo = (await response.json()) as Record<string, unknown>;
    expect(userinfo).toMatchObject({ sub: WITHOUT_ROW.username });
    expectNoExtraClaims(userinfo);
  });

  it('writes ONE "let in without a row" line per request, with the username and nothing else personal', async () => {
    const { s, capture } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }));

    const lines = allowedLines(capture);
    // The login (interaction), two resumes of the authorization (after the
    // login, and after the silent consent hop), the code exchange: one line
    // each, never a second from extraTokenClaims within the same request.
    expect(lines.map((line) => line.stage)).toEqual(['login', 'authorization', 'authorization', 'code']);
    for (const line of lines) {
      expect(line).toMatchObject({
        level: 'info',
        username: WITHOUT_ROW.username,
        clientId: 'webmail-prova',
        reason: 'claims_user_not_found_allowed',
        policy: 'optional',
      });
      expect(line).not.toHaveProperty('principal');
      expect(line).not.toHaveProperty('memberOf');
      expect(line).not.toHaveProperty('remote');
    }
  });

  it('keeps the memo: one query per request, the optional decision included', async () => {
    const { s, driver } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }));
    // The same four requests as above, four queries — as for a required
    // client before 1.4.0: the policy adds none.
    expect(driver.queriedUsernames).toEqual(Array(4).fill(WITHOUT_ROW.username));
  });
});

// ---------------------------------------------------------------------------
describe('b. the optional client, a person with a row', () => {
  it('gets the claims exactly as before', async () => {
    const { s, capture } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(
      webmail,
      await login(s, webmail, { ...WITH_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }),
    );
    expect(decodeJwtPayload(tokens.id_token!)).toMatchObject({ remoteId: 4217, name: 'Con Riga' });
    expect(decodeJwtPayload(tokens.access_token)).toMatchObject({ remoteId: 4217, name: 'Con Riga' });
    expect(allowedLines(capture)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
describe('c. the refresh of the optional client', () => {
  it('no row: the refresh succeeds, nothing is revoked, one line with stage refresh', async () => {
    const { s, capture } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT }));

    const first = await refresh(s, 'webmail-prova', tokens.refresh_token!);
    expect(first.status).toBe(200);
    expectNoExtraClaims(decodeJwtPayload(first.body.id_token as string));
    expect(allowedLines(capture).at(-1)).toMatchObject({ stage: 'refresh', clientId: 'webmail-prova' });

    // Nothing was revoked: the rotated refresh token keeps working.
    const second = await refresh(s, 'webmail-prova', first.body.refresh_token as string);
    expect(second.status).toBe(200);
    expect(capture.records.filter((record) => record.revoked === true)).toHaveLength(0);
  });

  it('the row appears in between: the next refresh carries the claims', async () => {
    const { s, driver } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT }));

    driver.rows!.set(WITHOUT_ROW.username, [{ remoteId: 99, name: 'Senza Riga' }]);
    const refreshed = await refresh(s, 'webmail-prova', tokens.refresh_token!);
    expect(refreshed.status).toBe(200);
    expect(decodeJwtPayload(refreshed.body.id_token as string)).toMatchObject({ remoteId: 99, name: 'Senza Riga' });
  });
});

// ---------------------------------------------------------------------------
describe('d. a database that cannot answer: fail closed for the optional client too', () => {
  it('the login is refused with "riprovare", never let in without claims', async () => {
    const { s, driver, capture } = await server();
    driver.failWith = new Error('connect ECONNREFUSED');
    const webmail = await discoverFor(s, 'webmail-prova');
    const failure = await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT })
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(LoginRejected);
    expect((failure as LoginRejected).body).toMatch(/riprovare/i);
    expect(allowedLines(capture)).toHaveLength(0);
  });

  it('the refresh gets temporarily_unavailable, the chain stays, and works again once the database is back', async () => {
    const { s, driver } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(webmail, await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT }));

    driver.failWith = new Error('connect ECONNREFUSED');
    const refused = await refresh(s, 'webmail-prova', tokens.refresh_token!);
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe('temporarily_unavailable');

    delete driver.failWith;
    const again = await refresh(s, 'webmail-prova', tokens.refresh_token!);
    expect(again.status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
describe('e. the required client is unchanged', () => {
  it('no row: refused at login with the Italian page', async () => {
    const { s } = await server();
    const portale = await discoverFor(s, 'portale-prova');
    const failure = await login(s, portale, { ...WITHOUT_ROW, redirectUri: PORTALE_REDIRECT })
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(LoginRejected);
    expect((failure as LoginRejected).body).toContain('non risulta agganciata a nessun utente del gestionale');
  });

  it('the row disappears: the refresh is invalid_grant and the chain is revoked, as before', async () => {
    const { s, driver, capture } = await server();
    const portale = await discoverFor(s, 'portale-prova');
    const tokens = await exchange(portale, await login(s, portale, { ...WITH_ROW, redirectUri: PORTALE_REDIRECT }));

    driver.rows!.delete(WITH_ROW.username);
    const refused = await refresh(s, 'portale-prova', tokens.refresh_token!);
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe('invalid_grant');
    expect(capture.withReason('claims_user_not_found').filter((r) => r.revoked === true).at(-1))
      .toMatchObject({ clientId: 'portale-prova', policy: 'required', stage: 'refresh' });
  });
});

// ---------------------------------------------------------------------------
describe('f. the shared SSO session', () => {
  it('no row: in through the optional client, then the required client on the same session gets access_denied', async () => {
    const { s, capture } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const first = await login(s, webmail, { ...WITHOUT_ROW, redirectUri: WEBMAIL_REDIRECT });
    const webmailTokens = await exchange(webmail, first);

    const portale = await discoverFor(s, 'portale-prova');
    const interactive = await authorizeOnSession(s, portale, first.browser, PORTALE_REDIRECT);
    expect(interactive.callback.searchParams.get('error')).toBe('access_denied');
    expect(interactive.callback.searchParams.get('code')).toBeNull();
    expect(interactive.callback.searchParams.get('state')).toBe(interactive.state);

    const silent = await authorizeOnSession(s, portale, first.browser, PORTALE_REDIRECT, { prompt: 'none' });
    expect(silent.callback.searchParams.get('error')).toBe('access_denied');
    expect(silent.callback.searchParams.get('code')).toBeNull();

    expect(capture.withReason('claims_user_not_found').at(-1)).toMatchObject({
      stage: 'authorization',
      clientId: 'portale-prova',
      policy: 'required',
      revoked: false,
    });

    // The session and the optional client survived: a silent re-authorization
    // and a refresh both work.
    const again = await authorizeOnSession(s, webmail, first.browser, WEBMAIL_REDIRECT, { prompt: 'none' });
    expect(again.callback.searchParams.get('error')).toBeNull();
    expect((await exchange(webmail, again)).id_token).toBeTruthy();
    expect((await refresh(s, 'webmail-prova', webmailTokens.refresh_token!)).status).toBe(200);
  });

  it('with a row: optional then required on the same session, a code without a form, claims in both', async () => {
    const { s } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const first = await login(s, webmail, { ...WITH_ROW, redirectUri: WEBMAIL_REDIRECT });
    expect(decodeJwtPayload((await exchange(webmail, first)).id_token!)).toMatchObject({ remoteId: 4217 });

    const portale = await discoverFor(s, 'portale-prova');
    const reused = await authorizeOnSession(s, portale, first.browser, PORTALE_REDIRECT);
    expect(reused.callback.searchParams.get('error')).toBeNull();
    const tokens = await exchange(portale, reused);
    expect(decodeJwtPayload(tokens.id_token!)).toMatchObject({ aud: 'portale-prova', remoteId: 4217, name: 'Con Riga' });
  });
});

// ---------------------------------------------------------------------------
describe('g. the token exchange always requires the row', () => {
  it('a subject token of the optional client, person with no row: refused, and the webmail chain is not revoked', async () => {
    const { s } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(
      webmail,
      await login(s, webmail, { ...WITHOUT_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }),
    );
    expect(decodeJwtPayload(tokens.access_token)).toMatchObject({ aud: 'agent-service', client_id: 'webmail-prova' });

    const refused = await exchangeRequest(s, exchangeFields(tokens.access_token), { assertion: await assertion(s, keys) });
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe('invalid_grant');

    expect((await refresh(s, 'webmail-prova', tokens.refresh_token!)).status).toBe(200);
  });

  it('the same exchange for a person with a row works', async () => {
    const { s } = await server();
    const webmail = await discoverFor(s, 'webmail-prova');
    const tokens = await exchange(
      webmail,
      await login(s, webmail, { ...WITH_ROW, scope: 'openid agent', redirectUri: WEBMAIL_REDIRECT }),
    );
    const allowed = await exchangeRequest(s, exchangeFields(tokens.access_token), { assertion: await assertion(s, keys) });
    expect(allowed.status).toBe(200);
  });
});

