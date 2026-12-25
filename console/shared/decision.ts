// What a person signs about one held payment. guard/approvals.py checks the same claims.
import { sha256, sign, type Signer, StatementError, verify } from "./jws.ts";

export const DECISION_TYP = "aaif-demo-approval+jwt";
export const LOGIN_TYP = "aaif-demo-console-login+jwt"; // its own type, so a login can never be read as an approval

export type Verdict = "approve" | "deny";

/** The facts of one payment, by the names that the guard uses. */
export interface Facts {
  cart_id: string;
  items_hash: string;
  amount_minor: number;
  currency: string;
  payee_id: string;
  agent_jkt: string;
  mandate_id: string;
}

export interface Held {
  approval_id: string;
  issuer_jkt: string;
  facts: Facts;
  expires_at: number;
}

const FACTS = ["cart_id", "items_hash", "amount_minor", "currency", "payee_id", "agent_jkt", "mandate_id"] as const;

function claimsFor(held: Held, verdict: Verdict): Record<string, unknown> {
  const facts = Object.fromEntries(FACTS.map((name) => [name, held.facts[name]]));
  return { jti: held.approval_id, iss: held.issuer_jkt, decision: verdict, ...facts };
}

/** The lines are part of the signature through their hash, so check them before anyone reads them. */
export async function linesMatch(items_json: string, items_hash: string): Promise<boolean> {
  return (await sha256(items_json)) === items_hash;
}

export async function signDecision(signer: Signer, held: Held, verdict: Verdict, items_json: string, now: number): Promise<string> {
  if (signer.jkt !== held.issuer_jkt) throw new StatementError("this device did not sign the mandate");
  if (!(await linesMatch(items_json, held.facts.items_hash))) throw new StatementError("the cart lines do not match their hash");
  return sign(signer, DECISION_TYP, { ...claimsFor(held, verdict), iat: now, exp: held.expires_at });
}

/** The verdict, if the right key signed exactly this payment and the deadline has not passed. */
export async function readDecision(statement: string, held: Held, now: number): Promise<Verdict> {
  const { claims, jkt } = await verify(statement, DECISION_TYP);
  if (jkt !== held.issuer_jkt) throw new StatementError("not signed by the key that signed the mandate");
  const { iat: _iat, exp, ...signed } = claims;
  if (!Number.isSafeInteger(exp) || now >= (exp as number)) throw new StatementError("the signed statement has expired");
  const verdict = signed.decision;
  if (verdict !== "approve" && verdict !== "deny") throw new StatementError("the statement neither approves nor denies");
  const expected = claimsFor(held, verdict);
  const names = Object.keys(expected);
  if (Object.keys(signed).length !== names.length || names.some((n) => signed[n] !== expected[n])) {
    throw new StatementError("the signed facts are not this payment");
  }
  return verdict;
}

/** Which request a statement is about. Not verified: use it only to look the request up. */
export async function decisionId(statement: string): Promise<string> {
  const { claims } = await verify(statement, DECISION_TYP);
  if (typeof claims.jti !== "string") throw new StatementError("the statement names no request");
  return claims.jti;
}
