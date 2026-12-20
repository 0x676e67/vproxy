import { useEffect, useRef, useState } from "react";
import type { ManagementClient } from "../api/client";
import { apiError, changeUnknown, type ApiError } from "../api/error";
import { errorMessage } from "../api/messages";
import type { PresetChange } from "../api/presets";
import type { RoutingMutation } from "../api/routing";
import { policyWritable, type PolicyContext, type Saved } from "../api/scope";
import { useManagement } from "../auth/context";
import type { MessageKey } from "./useMessages";
import { useSessionRead } from "./useSessionRead";

/** Only routing and preset edits can resume from a fresh policy snapshot.
 * Identity changes and node operations require their own explicit review. */
export function usePolicyEditor<
  T extends { context: PolicyContext; data: { revision: string } },
>(
  read: (client: ManagementClient, signal: AbortSignal) => Promise<T>,
  writeBlocked = false,
) {
  const {
    controller,
    state: { session },
  } = useManagement();
  const {
    value: view,
    loading,
    error,
    refresh,
    isPending,
  } = useSessionRead(read);
  const request = useRef<AbortController | null>(null);
  const [write, setWrite] = useState<"saving" | ApiError | null>(null);

  useEffect(() => () => request.current?.abort(), [read, session]);
  // A failed GET says nothing about whether the write landed.
  useEffect(() => {
    if (view) setWrite(null);
  }, [view]);

  const denied = !!view && !policyWritable(view.context);
  const disabled = !view || denied || writeBlocked || !!write;
  async function save(
    change: RoutingMutation | PresetChange,
    finish: (result: Saved | null) => void,
  ) {
    // Only the accepted submit may dismiss the dialog or refresh its owner.
    if (!session || !view || disabled || request.current || isPending())
      return false;
    const active = new AbortController();
    request.current = active;
    setWrite("saving");
    let result: Saved | null = null;
    try {
      result = await controller.resource<Saved>(
        session,
        (client, csrf, signal) =>
          "action" in change
            ? client.saveRouting(view.context, change, csrf, signal)
            : client.savePresets(view.context, change, csrf, signal),
        active.signal,
      );
      setWrite(null);
    } catch (failure) {
      if (active.signal.aborted) return false;
      setWrite(apiError(failure));
    } finally {
      request.current = null;
    }
    finish(result);
    return result !== null;
  }

  const saving = write === "saving";
  const failure = saving ? null : write;
  const errors: MessageKey[] = [];
  if (changeUnknown(failure)) errors.push("change.unknown");
  else if (view && failure) errors.push(errorMessage(failure));
  if (error) errors.push(errorMessage(error));
  return {
    view,
    loading,
    saving,
    denied,
    disabled,
    errors,
    refresh:
      (error ?? failure)?.code === "invalid_csrf"
        ? () => controller.check()
        : refresh,
    save,
  };
}
