import { useCallback, useEffect, useMemo, useState } from "react";
import type { Signer } from "../shared/jws.ts";
import { connect, type Request } from "./api.ts";
import { loadSigner, makeSigner } from "./device.ts";
import { Guards } from "./guards.tsx";
import { History } from "./history.tsx";
import { useAction, useNow } from "./hooks.ts";
import { Queue } from "./queue.tsx";

export function App() {
  const [signer, setSigner] = useState<Signer | null | undefined>();
  const [fault, setFault] = useState("");
  useEffect(() => {
    if (!window.isSecureContext) return setFault("Open this page over https. The browser does not sign on an insecure page.");
    loadSigner().then((found) => setSigner(found ?? null), () => setFault("This browser does not let the page keep a key. A private window can cause this."));
  }, []);

  if (fault) return <main className="welcome"><h1>Approval console</h1><p className="problem" role="alert">{fault}</p></main>;
  if (signer === undefined) return null;
  if (signer === null) return <Welcome onKey={setSigner} />;
  return <Console key={signer.jkt} signer={signer} onForget={() => setSigner(null)} />;
}

function Welcome({ onKey }: { onKey: (signer: Signer) => void }) {
  const [create, busy, problem] = useAction(async () => onKey(await makeSigner()));
  return (
    <main className="welcome">
      <h1>Approval console</h1>
      <p className="lead">When an AI agent wants to pay more than you allowed, the payment waits here until you decide.</p>
      <p>You approve with a key that this browser makes now. The key cannot be copied out of the browser, and the console never gets it. There is no account and no password.</p>
      <button type="button" className="primary" onClick={create} disabled={busy}>{busy ? "Creating the key" : "Create a key on this device"}</button>
      {problem && <p className="problem" role="alert">{problem}</p>}
      <p className="note">This is a demo. It moves no real money, and you can try it with sample payments.</p>
    </main>
  );
}

const PAGES = [["#/", "Queue"], ["#/history", "History"], ["#/guards", "Guards"]] as const;

function Console({ signer, onForget }: { signer: Signer; onForget: () => void }) {
  const call = useMemo(() => connect(signer), [signer]);
  const hash = useHash();
  const [requests, setRequests] = useState<Request[] | null>(null);
  const [problem, setProblem] = useState("");
  const now = useNow();

  const refresh = useCallback(async () => {
    try {
      setRequests((await call("requests")).requests);
      setProblem("");
    } catch (error) {
      setProblem((error as Error).message);
    }
  }, [call]);
  useEffect(() => {
    const tick = () => void (document.visibilityState === "visible" && refresh());
    tick();
    const timer = setInterval(tick, 4000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [refresh]);

  const waiting = requests?.filter((r) => r.status === "PENDING" && r.expiresAt > now).length ?? 0;
  useEffect(() => {
    document.title = waiting ? `(${waiting}) Approval console` : "Approval console";
  }, [waiting]);

  const page = hash === "#/history" || hash === "#/guards" ? hash : "#/";
  return (
    <>
      <header className="top">
        <strong>Approval console</strong>
        <nav aria-label="Pages">
          {PAGES.map(([href, name]) => (
            <a key={href} href={href} aria-current={page === href ? "page" : undefined}>
              {name}
              {href === "#/" && waiting > 0 && <span className="count" aria-label={`, ${waiting} waiting`}>{waiting}</span>}
            </a>
          ))}
        </nav>
      </header>
      {problem && <p className="problem banner" role="alert">{problem} The page tries again every few seconds.</p>}
      {page === "#/history" ? (
        <History call={call} signer={signer} />
      ) : page === "#/guards" ? (
        <Guards call={call} signer={signer} onForget={onForget} />
      ) : (
        <Queue call={call} signer={signer} requests={requests} refresh={refresh} now={now} selected={/^#\/r\/([\w-]+)$/.exec(hash)?.[1]} />
      )}
    </>
  );
}

function useHash(): string {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const update = () => setHash(location.hash);
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return hash;
}
