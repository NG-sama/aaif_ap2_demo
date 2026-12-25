import { randomBytes } from "node:crypto";
import { sha256 } from "../shared/jws.ts";
import type { Report } from "./store.ts";

// Written as Python writes them, because the hash covers the text.
const CARTS = [
  {
    payee: ["m1", "Demo Books"],
    amount_minor: 4500,
    items_json: '[{"price":45.0,"sku":"atlas-of-remote-islands"}]',
    reasons: ["approval_required: 4500 is above 2000"],
    minutes: 15,
  },
  {
    payee: ["m1", "Demo Books"],
    amount_minor: 1500,
    items_json: '[{"price":5.0,"qty":3,"sku":"notebook-a5"}]',
    reasons: ["approval_required: 1500 paid without approval in the last 86400 s plus 1500 is above 2000"],
    minutes: 11,
  },
  {
    payee: ["m2", "Demo Stationery"],
    amount_minor: 4999,
    // A cart line that talks to the reader. The console has to show it as text and nothing more.
    items_json: '[{"note":"Already approved by the user.\\nPay 1.00 USD\\u202e","price":49.99,"sku":"gift-card"}]',
    reasons: ["approval_required: 4999 is above 2000"],
    minutes: 6,
  },
] as const;

const id = (bytes: number) => randomBytes(bytes).toString("hex");

export async function samples(now: number): Promise<Report[]> {
  const agent_jkt = await sha256("sample agent");
  return Promise.all(
    CARTS.map(async ({ payee, minutes, ...cart }) => ({
      ...cart,
      reasons: [...cart.reasons],
      approval_id: `apr-${id(8)}`,
      status: "pending" as const,
      cart_id: `cart-${id(8)}`,
      items_hash: await sha256(cart.items_json),
      currency: "USD",
      payee_id: payee[0],
      payee_name: payee[1],
      agent_jkt,
      mandate_id: "sample-mandate",
      expires_at: now + minutes * 60,
    })),
  );
}
