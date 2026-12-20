/** A read schedules its successor only after it settles. Returning null ends
 * the run, e.g. when the server requires a fresh cursor or a manual refresh. */
export function pollVisible(
  read: (signal: AbortSignal) => Promise<number | null>,
  onVisibility: (hidden: boolean) => void,
) {
  let active: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let finished = false;

  const tick = async (signal: AbortSignal) => {
    const delay = await read(signal);
    if (signal.aborted) return;
    if (delay === null) finished = true;
    else timer = setTimeout(() => void tick(signal), delay);
  };
  const stop = () => {
    clearTimeout(timer);
    active?.abort();
    active = null;
  };
  const visibility = () => {
    const hidden = document.visibilityState === "hidden";
    onVisibility(hidden);
    if (hidden) stop();
    else if (!finished && !active) {
      active = new AbortController();
      void tick(active.signal);
    }
  };
  document.addEventListener("visibilitychange", visibility);
  visibility();
  return () => {
    document.removeEventListener("visibilitychange", visibility);
    stop();
  };
}
