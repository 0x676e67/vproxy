import { apiError, waitForRead, type ManagementClient } from "../../api/client";
import type { Query } from "../../api/contract";
import type { Page, ProxyUser, UserSearchInput } from "../../api/proxy";
import { readPolicyView, type PolicyContext } from "../../api/scope";

export interface UserView extends PolicyContext {
  page: Page<ProxyUser>;
}

/** A busy local metadata read retries the full view. Never retry a remote
 * observation, a write, or a secret request. */
export async function readUserView(
  client: ManagementClient,
  peer: string | null,
  options: Query<"/proxy/users">,
  search: UserSearchInput | null,
  signal: AbortSignal,
): Promise<UserView> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    try {
      const { context, data: page } = await readPolicyView(
        client,
        peer,
        signal,
        () =>
          search
            ? client.userSearch(peer, { ...options, ...search }, signal)
            : client.users(peer, options, signal),
        search ? "user_search_changed" : "policy_conflict",
      );
      return { ...context, page };
    } catch (cause) {
      const error = apiError(cause);
      if (
        peer !== null ||
        signal.aborted ||
        attempt >= 2 ||
        error.status !== 503 ||
        error.code !== "policy_busy"
      )
        throw cause;
    }
    await waitForRead(signal, 250 * (attempt + 1));
  }
}
