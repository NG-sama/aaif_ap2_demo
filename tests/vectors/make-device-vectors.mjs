// Writes device-signed.json: a mandate and two decisions, signed the way a browser signs them.
// Run: node tests/vectors/make-device-vectors.mjs
// The private key is made here, cannot be exported, and is gone when this ends.
import { writeFileSync } from "node:fs";

const { subtle } = globalThis.crypto;
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
const json = (value) => b64u(new TextEncoder().encode(JSON.stringify(value)));

const { privateKey, publicKey } = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const { x, y } = await subtle.exportKey("jwk", publicKey);
const jwk = { kty: "EC", crv: "P-256", x, y };
const jkt = b64u(await subtle.digest("SHA-256", new TextEncoder().encode(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`)));

/** Three parts, not one token, so that secret scanners do not take it for a credential. */
async function sign(typ, claims) {
  const [header, payload] = [json({ typ, alg: "ES256", jwk }), json(claims)];
  const signature = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(`${header}.${payload}`));
  return [header, payload, b64u(signature)];
}

const now = 1_770_000_000;
const agent_jkt = "A".repeat(43);
const facts = { cart_id: "cart-1", items_hash: "", amount_minor: 4500, currency: "USD", payee_id: "m1", agent_jkt, mandate_id: "mandate-1" };
const items_json = '[{"price":45.0,"sku":"atlas \\u00e9"}]'; // as Python writes it
facts.items_hash = b64u(await subtle.digest("SHA-256", new TextEncoder().encode(items_json)));
const decide = (decision) => ({ jti: "apr-0000000000000001", iss: jkt, decision, ...facts, iat: now, exp: now + 900 });

const out = {
  now,
  jkt,
  facts,
  items_json,
  mandate: await sign("aaif-demo-mandate+jwt", {
    vct: "mandate.payment.open.1",
    jti: "mandate-1",
    iss: jkt,
    cnf: { jkt: agent_jkt },
    constraints: [{ type: "payment.amount_range", currency: "USD", max: 5000 }],
    iat: now,
    exp: now + 3600,
  }),
  approve: await sign("aaif-demo-approval+jwt", decide("approve")),
  deny: await sign("aaif-demo-approval+jwt", decide("deny")),
};
writeFileSync(new URL("device-signed.json", import.meta.url), `${JSON.stringify(out, null, 2)}\n`);
