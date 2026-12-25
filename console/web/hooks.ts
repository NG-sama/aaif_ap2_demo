import { useEffect, useRef, useState } from "react";

/** Runs one action at a time. Gives [run, busy, problem]. */
export function useAction<A extends unknown[]>(work: (...args: A) => Promise<unknown>) {
  const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const run = async (...args: A) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setProblem("");
    try {
      await work(...args);
    } catch (error) {
      setProblem((error as Error).message);
    } finally {
      running.current = false;
      setBusy(false);
    }
  };
  return [run, busy, problem] as const;
}

const seconds = () => Math.floor(Date.now() / 1000);
export function useNow(): number {
  const [now, setNow] = useState(seconds);
  useEffect(() => {
    const timer = setInterval(() => setNow(seconds()), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

export function useCopy() {
  const [copied, setCopied] = useState("");
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(text);
    setTimeout(() => setCopied(""), 2000);
  };
  return [copied, copy] as const;
}
