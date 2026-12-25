import { buildSchema, parse, validate } from "graphql";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { limitsProblem } from "../shared/mandate.ts";
import { typeDefs } from "../server/graphql.ts";
import { documents } from "../web/api.ts";
import { explain } from "../web/queue.tsx";
import { cents, left, money, readLines, Untrusted } from "../web/text.tsx";

it("asks only for what the schema has", () => {
  const schema = buildSchema(typeDefs);
  for (const [name, document] of Object.entries(documents)) expect(validate(schema, parse(document)), name).toEqual([]);
});

describe("untrusted text", () => {
  const show = (text: string) => renderToStaticMarkup(createElement(Untrusted, { text }));
  it("shows markup as text", () => expect(show("<b>x</b>")).toContain("&lt;b&gt;x&lt;/b&gt;"));
  it.each(["\u202e", "\u200b", "\u00a0", "\n", "\u2028", "\u3164", "\u{e0041}"])("shows the hidden character %j", (c) => {
    expect(show(`a${c}b`)).toContain(`\\u{${c.codePointAt(0)!.toString(16)}}`);
  });
  it("leaves normal text alone", () => expect(show("Café 東京 5")).not.toContain("<mark"));
});

describe("cart lines", () => {
  it("reads price and quantity as the guard does", () => {
    expect(readLines('[{"price":45.0,"sku":"atlas"},{"price":0.29,"qty":3,"sku":"pen"}]')?.map((l) => l.total)).toEqual([4500, 87]);
  });
  it("shows every other field", () => {
    expect(readLines('[{"sku":"a","price":"x","note":{"b":1}}]')).toEqual([
      { name: "a", qty: 1, price: null, total: null, other: [["note", '{"b":1}'], ["price", "x"]] },
    ]);
  });
  it.each(["", "{}", "[1]", "[null]", "[[]]"])("gives up on %j", (text) => expect(readLines(text)).toBeNull());
});

it("reads amounts without rounding", () => {
  expect(["0.29", "12.5", "7", " 1.00 "].map(cents)).toEqual([29, 1250, 700, 100]);
  for (const bad of ["", "-1", "1.005", "1,00", "1e3"]) expect(cents(bad)).toBeNaN();
  expect(money(123456789, "USD")).toBe("1,234,567.89 USD");
});

it("says how much time is left", () => {
  expect([0, 59, 61, 3700].map(left)).toEqual(["Expired", "59 s left", "1 min 1 s left", "1 h 1 min left"]);
});

it("puts the guard's reasons in plain words", () => {
  expect(explain("approval_required: 4500 is above 2000", "USD")).toMatch("45.00 USD is above 20.00 USD");
  expect(explain("approval_required: 1500 paid without approval in the last 86400 s plus 1200 is above 2000", "USD")).toMatch("15.00 USD without you in the last 24 hours");
  expect(explain("something new", "USD")).toBe("something new");
});

it.each([
  [{ agent_jkt: "x" }, "43"],
  [{ agent_jkt: "B".repeat(43) }, "your own key"],
  [{ currency: "usd" }, "capital"],
  [{ max: Number.NaN }, "decimals"],
  [{ max: 0 }, "above zero"],
  [{ budget: 1 }, "at least"],
  [{ approval_above: 99_999 }, "Lower it"],
  [{ days: 0 }, "days"],
])("refuses the limits %j", (over, message) => {
  const good = { agent_jkt: "A".repeat(43), currency: "USD", max: 5000, budget: 20_000, approval_above: 2000, days: 7 };
  expect(limitsProblem(good, "B".repeat(43))).toBeNull();
  expect(limitsProblem({ ...good, ...over }, "B".repeat(43))).toMatch(message);
});
