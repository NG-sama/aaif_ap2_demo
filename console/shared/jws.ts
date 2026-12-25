// ES256 JWS and key thumbprints on WebCrypto. The same file runs in the browser and in Node.
// The format is the one that guard/mandate.py checks: exactly typ, alg and jwk in the header.

export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

export interface Signer {
  privateKey: CryptoKey;
  jwk: PublicJwk;
  jkt: string;
}

const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const ES256 = { name: "ECDSA", hash: "SHA-256" } as const;
const MAX_TOKEN_CHARS = 16_384;
const text = new TextEncoder();

export class StatementError extends Error {}

export function b64u(bytes: ArrayBuffer | Uint8Array): string {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function unb64u(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new StatementError("not base64url");
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
}

export async function sha256(value: string): Promise<string> {
  return b64u(await crypto.subtle.digest("SHA-256", text.encode(value)));
}

/** RFC 7638: the required members, in this order, without spaces. */
export const thumbprint = (jwk: PublicJwk) => sha256(`{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`);

/** A key that this device can use and nobody can copy out: `extractable` is false. */
export async function createSigner(): Promise<Signer> {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  const jwk: PublicJwk = { kty: "EC", crv: "P-256", x: x!, y: y! };
  return { privateKey, jwk, jkt: await thumbprint(jwk) };
}

export async function sign(signer: Pick<Signer, "privateKey" | "jwk">, typ: string, claims: object): Promise<string> {
  const part = (value: object) => b64u(text.encode(JSON.stringify(value)));
  const input = `${part({ typ, alg: "ES256", jwk: signer.jwk })}.${part(claims)}`;
  return `${input}.${b64u(await crypto.subtle.sign(ES256, signer.privateKey, text.encode(input)))}`;
}

/** The claims and the signer. Whether to trust that signer is up to the caller. */
export async function verify(token: string, typ: string): Promise<{ claims: Record<string, unknown>; jkt: string }> {
  const [header, payload, signature, ...rest] = token.length > MAX_TOKEN_CHARS ? [] : token.split(".");
  if (!header || !payload || !signature || rest.length) throw new StatementError("not a signed statement");
  const head = readObject(header);
  // An exact match also refuses `crit` and anything else that this code would ignore.
  if (Object.keys(head).sort().join() !== "alg,jwk,typ" || head.typ !== typ || head.alg !== "ES256") {
    throw new StatementError("unexpected statement header");
  }
  const jwk = readJwk(head.jwk);
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("jwk", { ...jwk }, ECDSA, false, ["verify"]);
    ok = await crypto.subtle.verify(ES256, key, unb64u(signature), text.encode(`${header}.${payload}`));
  } catch {
    // A point that is not on the curve ends here.
  }
  if (!ok) throw new StatementError("the signature does not match");
  return { claims: readObject(payload), jkt: await thumbprint(jwk) };
}

function readObject(part: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(unb64u(part)));
  } catch {
    throw new StatementError("unreadable statement");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new StatementError("unreadable statement");
  return value as Record<string, unknown>;
}

function readJwk(value: unknown): PublicJwk {
  const { kty, crv, x, y } = (value ?? {}) as Record<string, unknown>;
  const coordinate = /^[A-Za-z0-9_-]{43}$/;
  if (kty !== "EC" || crv !== "P-256" || typeof x !== "string" || typeof y !== "string" || !coordinate.test(x) || !coordinate.test(y)) {
    throw new StatementError("unsupported key");
  }
  return { kty, crv, x, y };
}
