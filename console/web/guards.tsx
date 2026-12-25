import { type FormEvent, useCallback, useEffect, useState } from "react";
import { signMandate } from "../shared/mandate.ts";
import type { Signer } from "../shared/jws.ts";
import type { Bridge, Call } from "./api.ts";
import { forgetSigner } from "./device.ts";
import { useAction, useCopy } from "./hooks.ts";
import { cents, when } from "./text.tsx";

export function Guards({ call, signer, onForget }: { call: Call; signer: Signer; onForget: () => void }) {
  return (
    <main className="page">
      <h1>Guards</h1>
      <p>A guard sits in front of the payment tool and holds what goes above your limit. Sign a limit, then connect the guard so that held payments reach you here.</p>
      <Limit signer={signer} />
      <Connections call={call} signer={signer} />
      <Device call={call} signer={signer} onForget={onForget} />
    </main>
  );
}

function Limit({ signer }: { signer: Signer }) {
  const [mandate, setMandate] = useState("");
  const [submit, busy, problem] = useAction(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name)).trim();
    setMandate("");
    const limits = { agent_jkt: text("agent"), currency: text("currency"), max: cents(text("max")), budget: cents(text("budget")), approval_above: cents(text("above")), days: Number(text("days")) };
    setMandate(await signMandate(signer, limits, Math.floor(Date.now() / 1000)));
  });
  return (
    <section aria-labelledby="limit">
      <h2 id="limit">Sign a spending limit</h2>
      <p>The limit names one agent by its key. Only the device that signed the limit can approve payments above it.</p>
      <form onSubmit={submit} noValidate>
        <label className="wide">Agent key thumbprint<input name="agent" autoComplete="off" spellCheck={false} aria-describedby="agent-help" /></label>
        <p id="agent-help" className="note wide">The agent's operator gives you this. For the demo agent, run <code>dpop-demo mandate agent-key</code>.</p>
        <label>Ask me above<input name="above" inputMode="decimal" defaultValue="20.00" /></label>
        <label>Most for one payment<input name="max" inputMode="decimal" defaultValue="50.00" /></label>
        <label>Most in total<input name="budget" inputMode="decimal" defaultValue="200.00" /></label>
        <label>Currency<input name="currency" defaultValue="USD" maxLength={3} autoCapitalize="characters" /></label>
        <label>Valid for days<input name="days" inputMode="numeric" defaultValue="7" /></label>
        <p className="note wide">"Ask me above" counts everything the agent paid without you in the last 24 hours, so it cannot split one payment into small ones.</p>
        <div className="wide"><button className="primary" disabled={busy}>Sign this limit</button></div>
        {problem && <p className="problem wide" role="alert">{problem}</p>}
      </form>
      {mandate && (
        <div className="result" role="status">
          <p>You signed the limit. Save it as <code>mandate.jws</code> on the guard's machine, then run:</p>
          <Copyable text={`dpop-demo mandate install mandate.jws --trust=${signer.jkt}`} />
          <p>The signed limit:</p>
          <Copyable text={mandate} />
        </div>
      )}
    </section>
  );
}

function Connections({ call, signer }: { call: Call; signer: Signer }) {
  const [bridges, setBridges] = useState<Bridge[]>();
  const [token, setToken] = useState("");
  const load = useCallback(async () => setBridges((await call("bridges")).me.bridges), [call]);
  const [add, adding, problem] = useAction(async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setToken((await call("createBridge", { label: String(new FormData(form).get("label")) })).createBridge.token);
    form.reset();
    await load();
  });
  const [remove, removing, removeProblem] = useAction(async (id: string) => {
    await call("removeBridge", { id });
    await load();
  });
  useEffect(() => void load().catch(() => {}), [load]);
  return (
    <section aria-labelledby="connect">
      <h2 id="connect">Connect a guard</h2>
      <p>The guard gets a token. With it, the guard can report held payments and collect your decisions. It cannot decide, and it cannot read your queue.</p>
      {!!bridges?.length && (
        <ul className="bridges">
          {bridges.map((b) => (
            <li key={b.id}>
              <span>{b.label}</span>
              <span className="note">{b.seenAt ? `Last seen ${when(b.seenAt)}` : "Not seen yet"}</span>
              <button type="button" disabled={removing} onClick={() => remove(b.id)}>Disconnect</button>
            </li>
          ))}
        </ul>
      )}
      <form className="inline" onSubmit={add}>
        <label>Name of the guard<input name="label" required maxLength={60} placeholder="Home server" /></label>
        <button disabled={adding}>Make a token</button>
      </form>
      {(problem || removeProblem) && <p className="problem" role="alert">{problem || removeProblem}</p>}
      {token && (
        <div className="result" role="status">
          <p>Copy the token now. The console keeps only a hash and cannot show it again.</p>
          <Copyable text={token} />
          <p>On the guard's machine, put the token in <code>APPROVAL_CONSOLE_TOKEN</code>, then run:</p>
          <Copyable text={`dpop-demo approvals sync --console ${location.origin} --user=${signer.jkt}`} />
        </div>
      )}
    </section>
  );
}

function Device({ call, signer, onForget }: { call: Call; signer: Signer; onForget: () => void }) {
  const [sure, setSure] = useState(false);
  const [forget, busy, problem] = useAction(async () => {
    await forgetSigner();
    await call("logout").catch(() => {}); // the key is gone either way
    onForget();
  });
  return (
    <section aria-labelledby="device">
      <h2 id="device">This device</h2>
      <p>The thumbprint identifies your key. Compare it with the one that the guard trusts.</p>
      <Copyable text={signer.jkt} />
      {sure ? (
        <div className="confirm">
          <p>There is no copy of this key. Without it you cannot approve payments under the limits that you signed.</p>
          <button type="button" className="refuse" disabled={busy} onClick={forget}>Delete the key</button> <button type="button" onClick={() => setSure(false)}>Keep it</button>
        </div>
      ) : (
        <button type="button" onClick={() => setSure(true)}>Delete this key</button>
      )}
      {problem && <p className="problem" role="alert">{problem}</p>}
    </section>
  );
}

function Copyable({ text }: { text: string }) {
  const [copied, copy] = useCopy();
  return (
    <div className="copyable">
      <code>{text}</code>
      <button type="button" onClick={() => void copy(text)}>{copied ? "Copied" : "Copy"}</button>
    </div>
  );
}
