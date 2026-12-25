import { useEffect, useRef, useState } from "react";
import { type Held, linesMatch, signDecision, type Verdict } from "../shared/decision.ts";
import type { Signer } from "../shared/jws.ts";
import type { Call, Request } from "./api.ts";
import { useAction } from "./hooks.ts";
import { left, money, readLines, Untrusted, when } from "./text.tsx";

export const STATUS = { PENDING: "Waiting", APPROVED: "Approved", DENIED: "Refused", EXPIRED: "Expired", PAID: "Paid" } as const;

export const held = (r: Request, issuer_jkt: string): Held => ({
  approval_id: r.id,
  issuer_jkt,
  expires_at: r.expiresAt,
  facts: {
    cart_id: r.cartId,
    items_hash: r.itemsHash,
    amount_minor: r.amountMinor,
    currency: r.currency,
    payee_id: r.payeeId,
    agent_jkt: r.agentJkt,
    mandate_id: r.mandateId,
  },
});

interface Props {
  call: Call;
  signer: Signer;
  requests: Request[] | null;
  refresh: () => Promise<void>;
  now: number;
  selected: string | undefined;
}

export function Queue({ call, signer, requests, refresh, now, selected }: Props) {
  const [addSamples, adding, problem] = useAction(async () => {
    await call("addSamples");
    await refresh();
  });
  if (!requests) return <main className="queue" aria-busy="true"><div className="list"><p className="note">Loading your queue</p></div></main>;

  const open = requests.filter((r) => r.status === "PENDING" && r.expiresAt > now).sort((a, b) => a.expiresAt - b.expiresAt);
  const closed = requests.filter((r) => !open.includes(r));
  const shown = requests.find((r) => r.id === selected);
  const samples = (
    <>
      <button type="button" onClick={addSamples} disabled={adding}>{adding ? "Adding" : "Add sample payments"}</button>
      {problem && <p className="problem" role="alert">{problem}</p>}
    </>
  );

  return (
    <main className={shown ? "queue has-detail" : "queue"}>
      <div className="list">
        <h1>{open.length ? "Waiting for you" : "Nothing waits for you"}</h1>
        {open.length > 0 && <Rows requests={open} selected={selected} now={now} />}
        {open.length === 0 && (
          <div className="empty">
            <p>A payment appears here when an agent goes above the limit that you signed.</p>
            <p><a href="#/guards">Connect a guard</a>, or try the page with payments from a made-up agent.</p>
            {samples}
          </div>
        )}
        {closed.length > 0 && (
          <>
            <h2>Earlier</h2>
            <Rows requests={closed} selected={selected} now={now} />
          </>
        )}
      </div>
      {shown ? (
        <Detail key={shown.id} request={shown} next={open.find((r) => r.id !== shown.id)} call={call} signer={signer} refresh={refresh} now={now} />
      ) : (
        <section className="detail placeholder"><p>{open.length ? "Choose a payment to read its cart." : "The cart of a payment opens here."}</p></section>
      )}
    </main>
  );
}

const statusNow = (r: Request, now: number) => ((r.status === "PENDING" || r.status === "APPROVED") && r.expiresAt <= now ? "EXPIRED" : r.status);

function Rows({ requests, selected, now }: { requests: Request[]; selected: string | undefined; now: number }) {
  return (
    <ul className="rows">
      {requests.map((r) => {
        const status = statusNow(r, now);
        return (
          <li key={r.id}>
            <a href={`#/r/${r.id}`} aria-current={r.id === selected ? "true" : undefined}>
              <span className="payee"><Untrusted text={r.payeeName} /></span>
              <span className="amount">{money(r.amountMinor, r.currency)}</span>
              <span className={status === "PENDING" && r.expiresAt - now < 120 ? "meta soon" : "meta"}>{status === "PENDING" ? left(r.expiresAt - now) : STATUS[status]}</span>
              {r.sample && <span className="meta sample">Sample</span>}
            </a>
          </li>
        );
      })}
    </ul>
  );
}

function Detail({ request: r, next, call, signer, refresh, now }: { request: Request; next: Request | undefined } & Omit<Props, "requests" | "selected">) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [match, setMatch] = useState<boolean>();
  const status = statusNow(r, now);
  const [decide, busy, problem] = useAction(async (verdict: Verdict) => {
    const statement = await signDecision(signer, held(r, signer.jkt), verdict, r.itemsJson, Math.floor(Date.now() / 1000));
    try {
      await call("decide", { statement });
    } finally {
      await refresh();
    }
  });
  useEffect(() => heading.current?.focus(), []);
  useEffect(() => {
    let current = true;
    void linesMatch(r.itemsJson, r.itemsHash).then((ok) => current && setMatch(ok));
    return () => void (current = false);
  }, [r.itemsJson, r.itemsHash]);

  const lines = readLines(r.itemsJson);
  const total = lines?.reduce((sum, l) => sum + (l.total ?? Number.NaN), 0) ?? Number.NaN;
  const price = money(r.amountMinor, r.currency);

  return (
    <section className="detail" aria-labelledby="payment">
      <a className="back" href="#/">Back to the queue</a>
      <h1 id="payment" ref={heading} tabIndex={-1}>
        <span className="figure">{price}</span> <span className="to">to <Untrusted text={r.payeeName} /></span>
      </h1>
      <p className="state" role="status">
        <span className={`tag ${status.toLowerCase()}`}>{STATUS[status]}</span>
        {status === "PENDING" && <span>{left(r.expiresAt - now)}</span>}
        {status === "APPROVED" && <span>Your agent has until {when(r.expiresAt)} to pay.</span>}
        {status === "EXPIRED" && <span>Nothing was paid. The agent has to ask again.</span>}
        {status === "DENIED" && <span>The guard refuses this cart.</span>}
      </p>

      <h2>Cart</h2>
      {match === false && <p className="problem" role="alert">These lines are not the ones that the guard recorded. You cannot approve them.</p>}
      {lines ? (
        <table className="cart">
          <thead><tr><th scope="col">Item</th><th scope="col">Each</th><th scope="col">Quantity</th><th scope="col">Total</th></tr></thead>
          <tbody>
            {lines.map((l, n) => (
              <tr key={n}>
                <td>
                  <Untrusted text={l.name} />
                  {l.other.map(([name, value]) => <div className="other" key={name}><Untrusted text={name} />: <Untrusted text={value} /></div>)}
                </td>
                <td>{l.price === null ? "Unknown" : money(l.price, r.currency)}</td>
                <td>{l.qty ?? "Unknown"}</td>
                <td>{l.total === null ? "Unknown" : money(l.total, r.currency)}</td>
              </tr>
            ))}
          </tbody>
          <tfoot><tr><th scope="row" colSpan={3}>To pay</th><td>{price}</td></tr></tfoot>
        </table>
      ) : (
        <p>The guard sent lines that this page cannot lay out. Read the exact text below.</p>
      )}
      {lines && total !== r.amountMinor && <p className="problem">The lines do not add up to {price}. Refuse if you do not know why.</p>}

      <h2>Why it waits</h2>
      <ul className="reasons">{r.reasons.map((reason, n) => <li key={n}><Untrusted text={explain(reason, r.currency)} /></li>)}</ul>

      <details>
        <summary>What you sign</summary>
        <p>Your signature covers these values and nothing else. The shop's name and the reasons above come from the guard and are not signed.</p>
        <dl className="facts">
          {Object.entries({ Request: r.id, Amount: price, "Shop id": r.payeeId, "Cart id": r.cartId, "Hash of the lines": r.itemsHash, "Agent key": r.agentJkt, "Spending limit": r.mandateId, "Valid until": when(r.expiresAt) }).map(([name, value]) => (
            <div key={name}><dt>{name}</dt><dd><Untrusted text={value} /></dd></div>
          ))}
        </dl>
        <p>The exact text of the lines:</p>
        <pre><Untrusted text={r.itemsJson} /></pre>
      </details>

      <div className="decide">
        {problem && <p className="problem" role="alert">{sentence(problem)}</p>}
        {status === "PENDING" && (
          <>
            <button type="button" className="primary" disabled={busy || !match} onClick={() => decide("approve")}>Approve {price}</button>
            <button type="button" className="refuse" disabled={busy || !match} onClick={() => decide("deny")}>Refuse</button>
          </>
        )}
        {status === "APPROVED" && <button type="button" className="refuse" disabled={busy} onClick={() => decide("deny")}>Take back the approval</button>}
        {status !== "PENDING" && next && <a href={`#/r/${next.id}`}>Next payment: {money(next.amountMinor, next.currency)}</a>}
      </div>
    </section>
  );
}

/** The guard's reasons in plain words. Text that has another form stays as it is. */
export function explain(reason: string, currency: string): string {
  const one = /^approval_required: (\d+) is above (\d+)$/.exec(reason);
  if (one) return `${money(Number(one[1]), currency)} is above ${money(Number(one[2]), currency)}, the most that your agent may pay without you.`;
  const many = /^approval_required: (\d+) paid without approval in the last (\d+) s plus (\d+) is above (\d+)$/.exec(reason);
  if (many) {
    const [paid, period, amount, above] = many.slice(1).map(Number) as [number, number, number, number];
    const hours = period % 3600 ? `${period} seconds` : `${period / 3600} hours`;
    return `Your agent paid ${money(paid, currency)} without you in the last ${hours}. With ${money(amount, currency)} more, it goes above ${money(above, currency)}.`;
  }
  return reason;
}

const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${text.endsWith(".") ? "" : "."}`;
