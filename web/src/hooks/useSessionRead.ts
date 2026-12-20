import { useCallback, useEffect, useRef, useState } from "react";
import type { ManagementClient } from "../api/client";
import { ApiError, apiError } from "../api/error";
import { useManagement } from "../auth/context";

type Reader<T> = (client: ManagementClient, signal: AbortSignal) => Promise<T>;

interface ReadView<T> {
  read: Reader<T>;
  epoch: number;
  value: T | null;
  status: "loading" | "ready" | "cancelled" | ApiError;
}

/** The memoized reader identifies the query. Refresh returns the new snapshot
 * only if this read still belongs to the active session and query. */
export function useSessionRead<T>(
  read: Reader<T>,
  {
    enabled = true,
    retain,
  }: { enabled?: boolean; retain?: "loading" | "failure" } = {},
) {
  const {
    controller,
    state: { session, busy },
  } = useManagement();
  const epoch = controller.generation();
  const [view, setView] = useState<ReadView<T> | null>(null);
  const pending = useRef<AbortController | null>(null);
  const blocked = !session || busy;
  const active = enabled && !blocked;

  const refresh = useCallback(async () => {
    if (!active || !session) return;
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    const current = () =>
      pending.current === request && controller.generation() === epoch;
    setView((previous) => ({
      read,
      epoch,
      status: "loading",
      value:
        retain && previous?.epoch === epoch && previous.read === read
          ? previous.value
          : null,
    }));
    try {
      const value = await controller.resource(
        session,
        (client, _csrf, signal) => read(client, signal),
        request.signal,
      );
      if (current()) {
        setView({ read, epoch, status: "ready", value });
        return value;
      }
    } catch (failure) {
      if (current()) {
        setView((previous) => ({
          read,
          epoch,
          status: apiError(failure),
          value: retain === "failure" ? (previous?.value ?? null) : null,
        }));
      }
    } finally {
      if (pending.current === request) pending.current = null;
    }
    return undefined;
  }, [active, controller, epoch, read, retain, session]);

  useEffect(() => {
    if (active) void refresh();
    else setView(null);
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [active, refresh]);

  const cancel = useCallback(() => {
    if (!pending.current) return;
    pending.current.abort();
    pending.current = null;
    setView({ read, epoch, status: "cancelled", value: null });
  }, [epoch, read]);

  const current =
    active && view?.epoch === epoch && view.read === read ? view : null;
  return {
    value: current?.value ?? null,
    error: current?.status instanceof ApiError ? current.status : null,
    loading: active && (!current || current.status === "loading"),
    cancelled: current?.status === "cancelled",
    blocked,
    isPending: () => pending.current !== null,
    cancel,
    refresh,
  };
}
