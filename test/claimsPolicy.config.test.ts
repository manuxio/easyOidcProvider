/**
 * The configuration contract of `extra_claims_policy` (1.4.0) on CLIENTS_JSON.
 *
 * Every client and group name here is invented: no real client may be written
 * into the code or the tests (CLAUDE.md, rule 1).
 */
import { describe, expect, it } from 'vitest';

import { createAuthServer } from '../src/app.js';
import { ConfigError, loadConfig, type Config } from '../src/config.js';
import { createCapturingLogger } from './helpers/captureLogger.js';

const SPNEGO_ENV = {
  IDENTITY_PROVIDER: 'spnego',
  REALM: 'ESEMPIO.TEST',
  LDAP_URL: 'ldaps://dc1.esempio.test',
  LDAP_BIND_DN: 'svc-auth@ESEMPIO.TEST',
  LDAP_BIND_PASSWORD: 'Svc.Passw0rd!',
  LDAP_BASE_DN: 'DC=esempio,DC=test',
};
const GROUP = 'CN=Gruppo Prova,DC=esempio,DC=test';

function load(clients: unknown[], env: Record<string, string> = SPNEGO_ENV): Config {
  return loadConfig({
    ISSUER_URL: 'https://auth.esempio.test',
    DATA_DIR: '',
    ...env,
    CLIENTS_JSON: JSON.stringify(clients),
  });
}

function problemsOf(clients: unknown[], env: Record<string, string> = SPNEGO_ENV): string[] {
  try {
    load(clients, env);
  } catch (error) {
    if (error instanceof ConfigError) return error.problems;
    throw error;
  }
  throw new Error('the configuration was accepted');
}

const user = (clientId: string, extra: Record<string, unknown> = {}) => ({
  client_id: clientId,
  application_type: 'web',
  redirect_uris: [`https://${clientId}.esempio.test/callback`],
  ...extra,
});

const MACHINE = {
  client_id: 'macchina-prova',
  client_secret: 'b4e2d1ef0c9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a392817060504',
  grant_types: ['client_credentials'],
  response_types: [],
  token_endpoint_auth_method: 'client_secret_basic',
};
const EXCHANGER = {
  client_id: 'servizio-prova',
  grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
  response_types: [],
  token_endpoint_auth_method: 'private_key_jwt',
};

describe('extra_claims_policy in CLIENTS_JSON', () => {
  it('absent -> required: the map stays empty', () => {
    const config = load([user('portale-prova')]);
    expect(config.clientExtraClaimsPolicy.size).toBe(0);
  });

  it('optional -> in Config.clientExtraClaimsPolicy and stripped from the oidc-provider metadata', () => {
    const config = load([user('webmail-prova', { extra_claims_policy: 'optional' }), user('portale-prova')]);
    expect(config.clientExtraClaimsPolicy.get('webmail-prova')).toBe('optional');
    expect(config.clientExtraClaimsPolicy.has('portale-prova')).toBe(false);
    expect(config.clients.find((c) => c.client_id === 'webmail-prova')).not.toHaveProperty('extra_claims_policy');
    expect(config.clients).toHaveLength(2);
  });

  it('an explicit required is accepted, stripped, and stored as the default (absent from the map)', () => {
    const config = load([user('portale-prova', { extra_claims_policy: 'required' })]);
    expect(config.clientExtraClaimsPolicy.size).toBe(0);
    expect(config.clients[0]).not.toHaveProperty('extra_claims_policy');
  });

  it.each([
    ['a capitalised value', 'Optional'],
    ['an unknown word', 'facoltativa'],
    ['a boolean', true],
    ['an empty string', ''],
    ['null', null],
    ['an array', ['optional']],
  ])('refuses %s, naming the accepted values', (_label, value) => {
    const problems = problemsOf([user('webmail-prova', { extra_claims_policy: value })]);
    expect(problems.join('\n')).toContain(
      'CLIENTS_JSON[0].extra_claims_policy must be one of "required", "optional"',
    );
  });

  it.each([
    ['optional', 'optional'],
    ['required', 'required'],
  ])('refuses %s on a machine-to-machine client', (_label, value) => {
    const problems = problemsOf([{ ...MACHINE, extra_claims_policy: value }]);
    expect(problems.join('\n')).toMatch(/CLIENTS_JSON\[0\]\.extra_claims_policy is only allowed on a user client/);
  });

  it.each([
    ['optional', 'optional'],
    ['required', 'required'],
  ])('refuses %s on a token exchange client', (_label, value) => {
    const problems = problemsOf([user('webmail-prova'), { ...EXCHANGER, extra_claims_policy: value }]);
    expect(problems.join('\n')).toMatch(/CLIENTS_JSON\[1\]\.extra_claims_policy is only allowed on a user client/);
  });

  it('coexists with required_ldap_groups on the same client: both maps filled, neither field left in the metadata', () => {
    const config = load([
      user('webmail-prova', { extra_claims_policy: 'optional', required_ldap_groups: [GROUP] }),
    ]);
    expect(config.clientExtraClaimsPolicy.get('webmail-prova')).toBe('optional');
    expect(config.clientRequiredGroups.get('webmail-prova')).toEqual([GROUP]);
    expect(config.clients[0]).not.toHaveProperty('extra_claims_policy');
    expect(config.clients[0]).not.toHaveProperty('required_ldap_groups');
  });

  it('a wrong policy next to valid groups still stops the start', () => {
    const problems = problemsOf([
      user('webmail-prova', { extra_claims_policy: 'sometimes', required_ldap_groups: [GROUP] }),
    ]);
    expect(problems.join('\n')).toContain('CLIENTS_JSON[0].extra_claims_policy must be one of');
  });

  it('optional with CLAIMS_SQL_ENABLED=false: accepted, and one warning at startup says it has no effect', async () => {
    const capture = createCapturingLogger();
    const config = loadConfig({
      ISSUER_URL: 'http://127.0.0.1:1',
      DATA_DIR: '',
      LOG_LEVEL: 'silent',
      IDENTITY_PROVIDER: 'dev-stub',
      DEV_STUB_USERS: JSON.stringify([{ username: 'utente.prova', password: 'Prova.Pass1', active: true }]),
      CLIENTS_JSON: JSON.stringify([user('webmail-prova', { extra_claims_policy: 'optional' })]),
    });
    const auth = await createAuthServer({ config, logger: capture.logger });
    try {
      const [warning] = capture.withReason('extra_claims_policy_without_claims');
      expect(warning).toMatchObject({ level: 'warn', optionalClients: ['webmail-prova'] });
    } finally {
      await auth.close();
    }
  });
});
