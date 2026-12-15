/**
 * The pure decision of the per-client extra claims policy (1.4.0).
 */
import { describe, expect, it } from 'vitest';

import {
  applyExtraClaimsPolicy,
  EXTRA_CLAIMS_REASONS,
  ExtraClaimsUnavailable,
  ExtraClaimsUserNotFound,
  extraClaimsPolicyOf,
} from '../../src/claims/index.js';

const ROW = { remoteId: 7, name: 'Utente Prova' };
const notFound = () => Promise.reject(new ExtraClaimsUserNotFound('senza.riga', 'no row'));
const silent = () => Promise.reject(
  new ExtraClaimsUnavailable('fake', EXTRA_CLAIMS_REASONS.unavailable, 'connect ECONNREFUSED'),
);

describe('applyExtraClaimsPolicy', () => {
  it.each(['required', 'optional'] as const)('a row found -> its claims, with policy %s', async (policy) => {
    await expect(applyExtraClaimsPolicy(Promise.resolve(ROW), policy))
      .resolves.toEqual({ claims: ROW, rowMissing: false });
  });

  it('no row + optional -> no claims at all, rowMissing', async () => {
    const resolved = await applyExtraClaimsPolicy(notFound(), 'optional');
    expect(resolved).toEqual({ claims: {}, rowMissing: true });
    expect(Object.keys(resolved.claims)).toHaveLength(0);
  });

  it('no row + required -> the refusal, unchanged', async () => {
    await expect(applyExtraClaimsPolicy(notFound(), 'required')).rejects.toBeInstanceOf(ExtraClaimsUserNotFound);
  });

  it.each(['required', 'optional'] as const)('a source that cannot answer -> fails closed, with policy %s', async (policy) => {
    await expect(applyExtraClaimsPolicy(silent(), policy)).rejects.toBeInstanceOf(ExtraClaimsUnavailable);
  });
});

describe('extraClaimsPolicyOf', () => {
  const policies = new Map([['webmail-prova', 'optional' as const]]);

  it('reads the map, and anything absent is required', () => {
    expect(extraClaimsPolicyOf(policies, 'webmail-prova')).toBe('optional');
    expect(extraClaimsPolicyOf(policies, 'portale-prova')).toBe('required');
    expect(extraClaimsPolicyOf(policies, undefined)).toBe('required');
  });
});
