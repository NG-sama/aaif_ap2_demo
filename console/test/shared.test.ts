import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { type Facts, LOGIN_TYP, linesMatch, readDecision, signDecision } from "../shared/decision.ts";
import { b64u, createSigner, sign, StatementError, unb64u, verify } from "../shared/jws.ts";
import { held, ITEMS, NOW, report } from "./helpers.ts";

// The Python guard is tested against the same file.
const vectors = JSON.parse(await readFile(new URL("../../tests/vectors/device-signed.json", import.meta.url), "utf8")) as {
  now: number; jkt: string; facts: Facts; items_json: string; approve: string[]; deny: string[]; mandate: string[];
};
const known = { approval_id: "apr-0000000000000001", issuer_jkt: vectors.jkt, facts: vectors.facts, expires_at: vectors.now + 900 };

describe("signed statements", () => {
  it("reads the statements that the guard also accepts", async () => {
    expect(await readDecision(vectors.approve.join("."), known, vectors.now)).toBe("approve");
    expect(await readDecision(vectors.deny.join("."), known, vectors.now)).toBe("deny");
    expect(await linesMatch(vectors.items_json, vectors.facts.items_hash)).toBe(true);
  });

  it("signs what it reads", async () => {
    const signer = await createSigner();
    const request = held(await report(), signer.jkt);
    expect(await readDecision(await signDecision(signer, request, "deny", ITEMS, NOW), request, NOW)).toBe("deny");
  });

  it.each(["cart_id", "items_hash", "amount_minor", "currency", "payee_id", "agent_jkt", "mandate_id"] as const)(
    "refuses a statement when %s differs",
    async (name) => {
      const facts = { ...vectors.facts, [name]: name === "amount_minor" ? 1 : "other" };
      await expect(readDecision(vectors.approve.join("."), { ...known, facts }, vectors.now)).rejects.toThrow("signed facts");
    },
  );

  it("refuses another signer, a late statement and another request", async () => {
    const approve = vectors.approve.join(".");
    await expect(readDecision(approve, { ...known, issuer_jkt: "x" }, vectors.now)).rejects.toThrow("not signed by the key");
    await expect(readDecision(approve, known, vectors.now + 900)).rejects.toThrow("expired");
    await expect(readDecision(approve, { ...known, approval_id: "apr-2" }, vectors.now)).rejects.toThrow("signed facts");
  });

  it("does not sign with the wrong device or over changed lines", async () => {
    const signer = await createSigner();
    await expect(signDecision(signer, known, "approve", vectors.items_json, NOW)).rejects.toThrow("did not sign the mandate");
    const mine = { ...known, issuer_jkt: signer.jkt };
    await expect(signDecision(signer, mine, "approve", ITEMS, NOW)).rejects.toThrow("do not match");
  });

  it("keeps the kinds of statement apart", async () => {
    const signer = await createSigner();
    const login = await sign(signer, LOGIN_TYP, { iss: signer.jkt });
    await expect(readDecision(login, { ...known, issuer_jkt: signer.jkt }, NOW)).rejects.toThrow("header");
    await expect(readDecision(vectors.mandate.join("."), known, vectors.now)).rejects.toThrow("header");
  });

  it("refuses broken input with one kind of error", async () => {
    const [h, p, s] = vectors.approve as [string, string, string];
    const flipped = b64u(unb64u(s).map((byte, n) => (n === 5 ? byte ^ 1 : byte)));
    const bad = ["", "a.b", "a.b.c", `${h}.${p}`, `${h}.${p}.${s}.x`, `${h}.${p}.${flipped}`, `${h}.${p}.é`, `${h}.W10.${s}`, "x".repeat(20_000)];
    for (const token of bad) await expect(verify(token, "aaif-demo-approval+jwt"), token.slice(0, 20)).rejects.toThrow(StatementError);
  });

  it("makes a key that cannot be copied out", async () => {
    const { privateKey } = await createSigner();
    expect(privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("jwk", privateKey)).rejects.toThrow();
  });
});
