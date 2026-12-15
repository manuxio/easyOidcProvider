/**
 * The per-client extra claims policy (1.4.0), as one pure decision.
 *
 * Both callers go through here: the login interaction (src/routes/interaction.ts)
 * and the provider's claimsFor (src/provider/index.ts), so "optional + no row"
 * cannot mean one thing at login and another at refresh.
 *
 *   row found                    → the claims, whatever the policy
 *   no row,   policy optional    → no claims, rowMissing: true (caller logs it)
 *   no row,   policy required    → rethrows ExtraClaimsUserNotFound (refusal)
 *   source could not answer      → rethrows, whatever the policy (fail closed)
 */
import {
  DEFAULT_EXTRA_CLAIMS_POLICY,
  ExtraClaimsUserNotFound,
  type ExtraClaims,
  type ExtraClaimsPolicy,
} from './types.js';

export interface ResolvedExtraClaims {
  claims: ExtraClaims;
  /** True only when the row is missing and the policy let the person in anyway. */
  rowMissing: boolean;
}

/** The policy of a client: absent from the map means the default, `required`. */
export function extraClaimsPolicyOf(
  policies: ReadonlyMap<string, ExtraClaimsPolicy>,
  clientId: string | undefined,
): ExtraClaimsPolicy {
  if (clientId === undefined) return DEFAULT_EXTRA_CLAIMS_POLICY;
  return policies.get(clientId) ?? DEFAULT_EXTRA_CLAIMS_POLICY;
}

export async function applyExtraClaimsPolicy(
  lookup: Promise<ExtraClaims>,
  policy: ExtraClaimsPolicy,
): Promise<ResolvedExtraClaims> {
  try {
    return { claims: await lookup, rowMissing: false };
  } catch (error) {
    if (policy === 'optional' && error instanceof ExtraClaimsUserNotFound) {
      return { claims: {}, rowMissing: true };
    }
    throw error;
  }
}
