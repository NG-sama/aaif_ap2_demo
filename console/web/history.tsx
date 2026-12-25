import { useEffect, useState } from "react";
import { readDecision } from "../shared/decision.ts";
import type { Signer } from "../shared/jws.ts";
import type { Call, Decision } from "./api.ts";
import { useCopy } from "./hooks.ts";
import { held } from "./queue.tsx";
import { money, Untrusted, when } from "./text.tsx";

type Checked = Decision & { valid: boolean };

/** This browser checks each signature itself, so the console cannot invent a decision or change one. */
async function check(d: Decision, signer: Signer): Promise<Checked> {
  const verdict = await readDecision(d.statement, held(d.request, signer.jkt), d.decidedAt).catch(() => null);
  return { ...d, valid: verdict === (d.verdict === "APPROVE" ? "approve" : "deny") };
}

export function History({ call, signer }: { call: Call; signer: Signer }) {
  const [decisions, setDecisions] = useState<Checked[]>();
  const [problem, setProblem] = useState("");
  const [copied, copy] = useCopy();
  useEffect(() => {
    let current = true;
    call("history")
      .then(({ history }: { history: Decision[] }) => Promise.all(history.map((d) => check(d, signer))))
      .then((checked) => current && setDecisions(checked), (error: Error) => current && setProblem(error.message));
    return () => void (current = false);
  }, [call, signer]);

  return (
    <main className="page">
      <h1>Your signed decisions</h1>
      <p>This browser checked every signature below with your key. The console can leave out a decision, but it cannot change or invent one.</p>
      {problem && <p className="problem" role="alert">{problem}</p>}
      {!decisions && !problem && <p className="note">Checking the signatures</p>}
      {decisions?.length === 0 && <p className="note">You have not decided on a payment yet. Open the <a href="#/">queue</a> to see what waits.</p>}
      {!!decisions?.length && (
        <table className="history">
          <thead><tr><th scope="col">Decision</th><th scope="col">Payment</th><th scope="col">Signed</th><th scope="col">Signature</th><th scope="col">Statement</th></tr></thead>
          <tbody>
            {decisions.map((d) => (
              <tr key={d.seq}>
                <td><span className={`tag ${d.verdict === "APPROVE" ? "approved" : "denied"}`}>{d.verdict === "APPROVE" ? "Approved" : "Refused"}</span></td>
                <td><a href={`#/r/${d.requestId}`}>{money(d.request.amountMinor, d.request.currency)}</a> to <Untrusted text={d.request.payeeName} /></td>
                <td>{when(d.decidedAt)}</td>
                <td className={d.valid ? undefined : "problem"}>{d.valid ? "Valid" : "Not valid"}</td>
                <td><button type="button" onClick={() => void copy(d.statement)}>{copied === d.statement ? "Copied" : "Copy"}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
