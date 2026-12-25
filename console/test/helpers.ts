import { createSigner, sha256, sign, type Signer } from "../shared/jws.ts";
import { LOGIN_TYP } from "../shared/decision.ts";
import { openMemory, openPostgres } from "../server/db.ts";
import type { Report } from "../server/store.ts";
import { Store } from "../server/store.ts";

export const ORIGIN = "http://console.test";
export const NOW = 1_770_000_000;
export const ITEMS = '[{"price":45.0,"sku":"atlas"}]';

/** `clock.now` can move. With TEST_DATABASE_URL the same tests run against a real PostgreSQL server. */
export async function openStore() {
  const db = process.env.TEST_DATABASE_URL ? await openPostgres(process.env.TEST_DATABASE_URL) : await openMemory();
  const clock = { now: NOW };
  return { db, clock, store: new Store(db, ORIGIN, { now: () => clock.now }) };
}

export async function loginStatement(signer: Signer, nonce: string, over: object = {}) {
  return sign(signer, LOGIN_TYP, { iss: signer.jkt, aud: ORIGIN, nonce, ...over });
}

let count = 0;
export async function report(over: Partial<Report> = {}): Promise<Report> {
  count += 1;
  const items_json = over.items_json ?? ITEMS;
  return {
    approval_id: `apr-${(Date.now() * 1000 + count).toString(16).padStart(16, "0")}`,
    status: "pending",
    cart_id: `cart-${count}`,
    items_hash: await sha256(items_json),
    amount_minor: 4500,
    currency: "USD",
    payee_id: "m1",
    agent_jkt: "A".repeat(43),
    mandate_id: "mandate-1",
    payee_name: "Demo Books",
    items_json,
    reasons: ["approval_required: 4500 is above 2000"],
    expires_at: NOW + 900,
    ...over,
  };
}

export const held = (r: Report, issuer_jkt: string) => ({ approval_id: r.approval_id, issuer_jkt, facts: r, expires_at: r.expires_at });
export { createSigner };
