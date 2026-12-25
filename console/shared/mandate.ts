// The spending limit that a person signs. guard/mandate.py and guard/policy.py check the same claims.
import { b64u, sign, type Signer } from "./jws.ts";

export const MANDATE_TYP = "aaif-demo-mandate+jwt";
const DAY = 24 * 3600;

/** Amounts are whole cents. */
export interface Limits {
  agent_jkt: string;
  currency: string;
  max: number;
  budget: number;
  approval_above: number;
  days: number;
}

/** Why the guard would refuse these limits, or null. */
export function limitsProblem(l: Limits, own_jkt: string): string | null {
  if (!/^[A-Za-z0-9_-]{43}$/.test(l.agent_jkt)) return "The agent's key thumbprint has 43 letters, digits, - or _.";
  if (l.agent_jkt === own_jkt) return "This is your own key. An agent must not hold the key that approves its payments.";
  if (!/^[A-Z]{3}$/.test(l.currency)) return "Write the currency as three capital letters, such as USD.";
  if (![l.max, l.budget, l.approval_above].every((n) => Number.isSafeInteger(n) && n >= 0)) return "Write each amount with at most two decimals, such as 50.00.";
  if (l.max === 0) return "The most for one payment must be above zero.";
  if (l.budget < l.max) return "The total must be at least the most for one payment.";
  if (l.approval_above > l.budget) return "Payments never reach the amount that needs your approval. Lower it.";
  if (!Number.isInteger(l.days) || l.days < 1 || l.days > 90) return "Choose between 1 and 90 days.";
  return null;
}

export async function signMandate(signer: Signer, l: Limits, now: number): Promise<string> {
  const problem = limitsProblem(l, signer.jkt);
  if (problem) throw new Error(problem);
  const { currency } = l;
  return sign(signer, MANDATE_TYP, {
    vct: "mandate.payment.open.1",
    jti: b64u(crypto.getRandomValues(new Uint8Array(16))),
    iss: signer.jkt,
    cnf: { jkt: l.agent_jkt },
    constraints: [
      { type: "payment.amount_range", currency, max: l.max },
      { type: "payment.budget", currency, max: l.budget },
      { type: "payment.agent_recurrence", frequency: "ON_DEMAND" },
      // Counted over a day, because otherwise an agent splits one payment into many small ones.
      { type: "x-aaif-demo.approval_threshold", currency, above: l.approval_above, period_seconds: DAY },
    ],
    iat: now,
    exp: now + l.days * DAY,
  });
}
