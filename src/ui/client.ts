import { useEffect, useState } from "preact/hooks";
import type { Api } from "../worker";
import HashWorker from "../worker?worker&inline";

type Fn = keyof Api;
type Head<T extends unknown[]> = T extends [...infer H, (p: number) => void] ? H : T;
interface Job { resolve(v: unknown): void; reject(e: Error): void; progress?(p: number): void }

let worker: Worker | undefined, next = 0;
const jobs = new Map<number, Job>();

const start = () => {
  const w = new HashWorker();
  w.onmessage = ({ data }: MessageEvent<{ n: number; value?: unknown; error?: string; progress?: number }>) => {
    const job = jobs.get(data.n);
    if (!job) return;
    if (data.progress !== undefined) return job.progress?.(data.progress);
    jobs.delete(data.n);
    if (data.error !== undefined) job.reject(new Error(data.error));
    else job.resolve(data.value);
  };
  w.onerror = () => { for (const j of jobs.values()) j.reject(new Error("The background worker could not start in this browser.")); jobs.clear(); };
  return w;
};

export const call = <F extends Fn>(fn: F, args: Head<Parameters<Api[F]>>, progress?: (p: number) => void) =>
  new Promise<Awaited<ReturnType<Api[F]>>>((resolve, reject) => {
    worker ??= start();
    jobs.set(++next, { resolve: resolve as Job["resolve"], reject, progress });
    worker.postMessage({ n: next, fn, args });
  });

/** Drop everything that is still running, such as a slow password hash nobody waits for any more. */
export const cancelAll = () => {
  worker?.terminate();
  worker = undefined;
  for (const j of jobs.values()) j.reject(new Error("Stopped."));
  jobs.clear();
};

export interface Async<T> { value?: T; error?: string; busy: boolean }

/** Run `job` after typing settles, and ignore answers that arrive too late. */
export const useAsync = <T>(job: () => Promise<T> | null, deps: unknown[], delay = 120): Async<T> => {
  const [state, set] = useState<Async<T>>({ busy: false });
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => {
      const work = (() => { try { return job(); } catch (e) { return Promise.reject(e as Error); } })();
      if (!work) return set({ busy: false });
      set((s) => ({ ...s, busy: true }));
      work.then((value) => live && set({ value, busy: false }), (e: Error) => live && set({ error: e.message, busy: false }));
    }, delay);
    return () => { live = false; clearTimeout(t); };
  }, deps);
  return state;
};
