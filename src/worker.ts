/** Runs every slow or heavy computation away from the page. */
import { ALGOS, algo, SLOW_LIMIT } from "./core/algos";
import { hex } from "./core/bytes";
import { cipher, withPassphrase, type Passphrase } from "./core/ciphers";
import { CIPHERS } from "./core/cipherinfo";
import { digest, hmac, stream } from "./core/digest";
import type { FormatId } from "./core/formats";
import { confirm, FORMATS, type Options } from "./core/password";

export interface HashRow { id: string; hex?: string; error?: string }

const api = {
  hash(ids: string[], data: Uint8Array, key?: Uint8Array): HashRow[] {
    return ids.map((id) => {
      try {
        return { id, hex: hex(key ? hmac(id, key, data) : digest(id, data)) };
      } catch (e) {
        return { id, error: (e as Error).message };
      }
    });
  },
  async hashFile(ids: string[], file: File, progress: (done: number) => void): Promise<HashRow[]> {
    const run = ids.map((id) => ({ id, h: algo(id).slow && file.size > SLOW_LIMIT ? null : stream(id) }));
    const step = 1 << 20;
    for (let o = 0; o < file.size; o += step) {
      const part = new Uint8Array(await file.slice(o, o + step).arrayBuffer());
      for (const r of run) r.h?.update(part);
      progress(Math.min(1, (o + step) / file.size));
    }
    return run.map(({ id, h }) => (h ? { id, hex: hex(h.digest()) } : { id, error: `Skipped: only runs on files up to ${SLOW_LIMIT >> 20} MB.` }));
  },
  password: (id: FormatId, pw: string, o: Options) => FORMATS[id].make(pw, o),
  confirm: (pw: string, hash: string, o: Options) => confirm(pw, hash, o, [...ALGOS]),
  cipher,
  passphrase: (id: string, mode: string, keyLen: number, p: Passphrase, data: Uint8Array, encrypt: boolean) =>
    withPassphrase(CIPHERS.find((c) => c.id === id)!, mode, keyLen, p, data, encrypt),
};
export type Api = typeof api;

self.onmessage = async ({ data: { n, fn, args } }: MessageEvent<{ n: number; fn: keyof Api; args: unknown[] }>) => {
  try {
    const call = api[fn] as (...a: unknown[]) => unknown;
    const value = await call(...args, (p: number) => self.postMessage({ n, progress: p }));
    self.postMessage({ n, value });
  } catch (e) {
    self.postMessage({ n, error: (e as Error).message || "Something went wrong." });
  }
};
