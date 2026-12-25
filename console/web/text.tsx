// Text from an agent or a shop is never trusted. React escapes markup. This file shows what the eye would miss.
import { Fragment } from "react";

// Control and format characters (direction marks, zero-width), and every space that is not the plain one.
const HIDDEN = /[\p{C}\p{Zl}\p{Zp}\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0]/u;
const PARTS = new RegExp(`(${HIDDEN.source})`, "u");

export function Untrusted({ text }: { text: string }) {
  return (
    <bdi className="untrusted">
      {text.split(PARTS).map((part, n) =>
        n % 2 ? <mark key={n} title="A character that you would not see">{`\\u{${part.codePointAt(0)!.toString(16)}}`}</mark> : <Fragment key={n}>{part}</Fragment>,
      )}
    </bdi>
  );
}

const amount = new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
/** The guard counts every currency in hundredths. */
export const money = (minor: number, currency: string) => `${amount.format(minor / 100)} ${currency}`;

/** "12.50" to 1250, without floating point. NaN if it is not an amount. */
export function cents(value: string): number {
  const match = /^(\d{1,9})(?:\.(\d{1,2}))?$/.exec(value.trim());
  return match ? Number(match[1]) * 100 + Number((match[2] ?? "").padEnd(2, "0")) : Number.NaN;
}

const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const when = (seconds: number) => date.format(seconds * 1000);

export function left(seconds: number): string {
  if (seconds <= 0) return "Expired";
  if (seconds < 60) return `${seconds} s left`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60} s left`;
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min left`;
}

export interface Line {
  name: string;
  qty: number | null;
  price: number | null;
  total: number | null;
  other: Array<[string, string]>;
}

/** The cart lines, or null if they are not a list of objects. Then the page shows the raw text. */
export function readLines(items_json: string): Line[] | null {
  let items: unknown;
  try {
    items = JSON.parse(items_json);
  } catch {
    return null;
  }
  if (!Array.isArray(items) || !items.every((i) => typeof i === "object" && i !== null && !Array.isArray(i))) return null;
  return items.map((item: Record<string, unknown>) => {
    const { price: rawPrice, qty: rawQty = 1, ...rest } = item;
    const price = readPrice(rawPrice);
    const qty = typeof rawQty === "number" && Number.isSafeInteger(rawQty) ? rawQty : null;
    const nameField = ["name", "title", "sku", "id"].find((n) => typeof rest[n] === "string");
    const other = Object.entries(rest).filter(([n]) => n !== nameField);
    if (price === null && rawPrice !== undefined) other.push(["price", rawPrice]);
    if (qty === null) other.push(["qty", rawQty]);
    return {
      name: nameField ? (rest[nameField] as string) : "No name",
      qty,
      price,
      total: price === null || qty === null ? null : price * qty,
      other: other.map(([n, v]) => [n, typeof v === "string" ? v : JSON.stringify(v)]),
    };
  });
}

function readPrice(value: unknown): number | null {
  const minor = cents(typeof value === "number" ? String(value) : typeof value === "string" ? value : "");
  return Number.isNaN(minor) ? null : minor;
}
