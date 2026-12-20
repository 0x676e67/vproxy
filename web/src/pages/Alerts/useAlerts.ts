import { useCallback, useEffect, useRef, useState } from "react";
import { apiError, type ApiError } from "../../api/client";
import type { AlertOptions, AlertPage, NodeAlertPage } from "../../api/alerts";
import { useManagement } from "../../auth/context";
import { pollVisible } from "../../hooks/pollVisible";

export const ALERT_POLL_MS = 10_000;
interface View {
  page: AlertPage | NodeAlertPage | null;
  error: ApiError | null;
  loading: boolean;
  received: number | null;
  receivedMonotonic: number | null;
  observerNode: string | null;
  interrupted: boolean;
}

const empty: View = {
  page: null,
  error: null,
  loading: false,
  received: null,
  receivedMonotonic: null,
  observerNode: null,
  interrupted: false,
};

interface Scope {
  epoch: number;
  peer: string | null;
}

/** Local observations resume on visibility. Each remote read requires its own
 * explicit request, including after a tab switch interrupted the last read. */
export function useAlerts(options: AlertOptions, peer: string | null = null) {
  const { controller, state } = useManagement();
  const session = state.session;
  const epoch = controller.generation();
  const [request, setRequest] = useState<Scope | null>(null);
  const issued = useRef<Scope | null>(null);
  const localIdentity = useRef<{ epoch: number; node: string } | null>(null);
  const [paused, setPaused] = useState(
    () => document.visibilityState === "hidden",
  );
  const [view, setView] = useState<View & Scope>({ ...empty, epoch, peer });
  useEffect(() => {
    if (!session || state.busy) return;
    const interrupt = () =>
      setView((previous) =>
        previous.loading
          ? {
              ...previous,
              loading: false,
              interrupted: peer !== null,
            }
          : previous,
      );
    const read = async (signal: AbortSignal) => {
      if (peer !== null) {
        if (
          request?.epoch !== epoch ||
          request.peer !== peer ||
          request === issued.current
        ) {
          interrupt();
          return null;
        }
        issued.current = request;
      }
      const current = () =>
        !signal.aborted && controller.generation() === epoch;
      setView((previous) => ({
        ...(previous.epoch === epoch && previous.peer === peer
          ? previous
          : empty),
        epoch,
        peer,
        loading: true,
        interrupted: false,
      }));
      try {
        const result = await controller.resource(
          session,
          async (client, _csrf, active) => {
            if (peer !== null) {
              await client.target(peer, active);
              return {
                page: await client.operationsAlerts(peer, options, active),
                observerNode: peer,
              };
            }
            // A local alert may refer to a different node's resource.
            if (localIdentity.current?.epoch !== epoch) {
              const node = await client.node(active);
              active.throwIfAborted();
              localIdentity.current = { epoch, node: node.node_id };
            }
            const observerNode = localIdentity.current.node;
            return { page: await client.alerts(options, active), observerNode };
          },
          signal,
        );
        if (!current()) return null;
        setView({
          ...empty,
          ...result,
          epoch,
          peer,
          received: Date.now(),
          receivedMonotonic: performance.now(),
        });
      } catch (failure) {
        if (!current()) return null;
        const error = apiError(failure);
        setView((previous) => ({ ...previous, loading: false, error }));
        if (error.status === 409 && error.code === "alerts_changed")
          return null;
      }
      return peer === null ? ALERT_POLL_MS : null;
    };
    return pollVisible(read, (hidden) => {
      setPaused(hidden);
      if (hidden) {
        issued.current = request;
        interrupt();
      }
    });
  }, [controller, session, epoch, state.busy, options, request, peer]);
  const reload = useCallback(() => setRequest({ epoch, peer }), [epoch, peer]);
  return {
    ...(view.epoch === epoch && view.peer === peer ? view : empty),
    paused,
    blocked: state.busy || !session,
    reload,
  };
}
