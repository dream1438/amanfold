// The one queue every service-worker operation runs in, so a sync never
// interleaves with an edit, a lock or an account deletion.
//
// The queue is not re-entrant. The message router already runs each request
// inside `serial`, so code reached from a request (everything in session.ts)
// must never `await serial(...)` itself: the new job waits for the running
// job to finish, and the running job waits for the new one, so both hang for
// ever. This is what happened when `deleteAccount` was wrapped in `serial`
// a second time. To start more work after the current job, queue it and do
// not wait for it (see `sync()` in session.ts, which returns nothing).

let chain: Promise<unknown> = Promise.resolve();
let running: { since: number; label: string } | undefined;

/** How long a job may run before test builds report it as stuck. */
export const STUCK_MS = 30_000;

/** Run `fn` after every job queued before it has settled. */
export function serial<T>(fn: () => Promise<T>, label = fn.name || "job"): Promise<T> {
  const job = async () => {
    running = { since: Date.now(), label };
    const watch = watchdog(label);
    try {
      return await fn();
    } finally {
      if (watch !== undefined) clearTimeout(watch);
      running = undefined;
    }
  };
  const run = chain.then(job, job);
  chain = run.catch(() => undefined);
  return run;
}

/** The job running now, for diagnostics. */
export function current(): { since: number; label: string } | undefined {
  return running;
}

declare const __AMANFOLD_TEST__: boolean;

// In test builds, name a job that never settles instead of hanging silently.
function watchdog(label: string): ReturnType<typeof setTimeout> | undefined {
  if (typeof __AMANFOLD_TEST__ === "undefined" || !__AMANFOLD_TEST__) return undefined;
  return setTimeout(() => {
    console.error(
      `amanfold: queued job "${label}" has not settled after ${STUCK_MS / 1000} s. ` +
        "Is it awaiting serial() or sync() from inside the queue? See background/queue.ts.",
    );
  }, STUCK_MS);
}
