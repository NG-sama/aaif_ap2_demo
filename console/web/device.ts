// The person's key. IndexedDB can hold a CryptoKey that no script can export, also not this one.
import { createSigner, type Signer } from "../shared/jws.ts";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("approval-console", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("keys");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function run<T>(mode: IDBTransactionMode, work: (keys: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction("keys", mode);
      const request = work(transaction.objectStore("keys"));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onabort = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

export const loadSigner = () => run<Signer | undefined>("readonly", (keys) => keys.get("device"));
export const forgetSigner = () => run("readwrite", (keys) => keys.delete("device"));

export async function makeSigner(): Promise<Signer> {
  const signer = await createSigner();
  // `add` fails if another tab made a key first. Then that key counts.
  await run("readwrite", (keys) => keys.add(signer, "device")).catch(() => {});
  await navigator.storage?.persist?.().catch(() => false); // ask the browser not to clear it
  return (await loadSigner())!;
}
