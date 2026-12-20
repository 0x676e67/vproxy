import {
  apiError,
  authenticationRequired,
  ApiError,
  type ManagementClient,
  type SessionView,
} from "../api/client";
import {
  passwordChangeDisposition,
  validCurrentPassword,
  validNewPassword,
  type PasswordChangeNotice,
} from "../api/password";
import { NodeChanges, type Scope, type Intent } from "./node-changes";
import { AlertAcknowledgements } from "./alert-acknowledgements";
import type { JournalFactory } from "./review-journal";

/** Client time schedules a server check, never an authentication decision. */
export function sessionRecheckDelay(
  expiresAt: number,
  now = Date.now(),
): number {
  const remainingSeconds = expiresAt - now / 1000;
  // A fast/skewed clock must not create an immediate session-check loop.
  return Math.min(8 * 60 * 60, Math.max(60, remainingSeconds)) * 1000;
}

const checking = {
  phase: "checking",
  session: null,
  busy: false,
  error: null,
} as const;
const signedOut = { ...checking, phase: "anonymous" } as const;
const signedIn = (session: SessionView) =>
  ({ phase: "authenticated", session, busy: false, error: null }) as const;

export type SessionState = Readonly<
  (
    | typeof checking
    | { phase: "error"; session: null; busy: false; error: ApiError }
    | {
        phase: "anonymous";
        session: null;
        busy: boolean;
        error: ApiError | null;
      }
    | {
        phase: "authenticated";
        session: SessionView;
        busy: boolean;
        error: ApiError | null;
      }
  ) & { passwordChangeNotice?: PasswordChangeNotice }
>;

export type SessionWork<T = unknown> = (
  client: ManagementClient,
  csrf: string,
  signal: AbortSignal,
) => Promise<T>;

/** Each session change invalidates every request that used the old identity. */
export class SessionController {
  // Only non-secret review notes survive a page reload.
  readonly nodeChanges: NodeChanges;
  readonly alertAcknowledgements: AlertAcknowledgements;
  private state: SessionState = checking;
  private readonly listeners = new Set<() => void>();
  private operation = 0;
  private lifetime = new AbortController();

  constructor(
    readonly client: ManagementClient,
    journal?: JournalFactory,
  ) {
    this.nodeChanges = new NodeChanges(journal);
    this.alertAcknowledgements = new AlertAcknowledgements(journal);
  }

  readonly snapshot = (): SessionState => this.state;
  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  private update(state: SessionState): void {
    this.state = state;
    this.listeners.forEach((listener) => listener());
  }

  cancel(): void {
    this.operation++;
    this.lifetime.abort();
  }

  private begin(state: SessionState): AbortSignal {
    this.cancel();
    this.lifetime = new AbortController();
    const { signal } = this.lifetime;
    this.update(state);
    return signal;
  }

  /** A displayed secret belongs to this generation, even after the same user signs back in. */
  readonly generation = (): number => this.operation;

  /** Closing a view or changing identity cancels the same work. Check for
   * late results even when a transport ignores the cancellation signal. */
  async resource<T>(
    expected: SessionView,
    work: SessionWork<T>,
    external?: AbortSignal,
  ): Promise<T> {
    if (this.state.session !== expected || this.state.busy)
      throw new DOMException("Aborted", "AbortError");
    const request = new AbortController();
    const sources = [this.lifetime.signal, request.signal];
    if (external) sources.push(external);
    const signal = AbortSignal.any(sources);
    try {
      signal.throwIfAborted();
      const result = await work(this.client, expected.csrf_token, signal);
      signal.throwIfAborted();
      return result;
    } catch (error) {
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      if (authenticationRequired(error)) this.authenticationLost(expected);
      throw apiError(error);
    } finally {
      // A composite read can reject before its sibling settles.
      request.abort();
    }
  }

  /** Registration, ownership and drain use one request. A service change
   * keeps its lease through separate receipt reads, so it owns that workflow. */
  async submitNode<T>(
    session: SessionView,
    {
      scope,
      intent,
      signal,
      current,
    }: {
      scope: Scope;
      intent: Exclude<Intent, { kind: "proxy-service" }>;
      signal: AbortSignal;
      current: () => boolean;
    },
    work: SessionWork<T>,
  ): Promise<T | undefined> {
    const owner = this.lifetime.signal;
    const valid = () =>
      !owner.aborted &&
      !signal.aborted &&
      this.state.session === session &&
      !this.state.busy &&
      current();
    const changes = this.nodeChanges;
    const token = await changes.begin(scope, intent, valid);
    if (!token) return;
    try {
      // The page or session may have changed while waiting for the browser lock.
      if (!valid()) {
        changes.notStarted(token);
        return;
      }
      const result = await this.resource(
        session,
        async (client, csrf, active) => {
          // Cancellation after dispatch cannot tell us whether the node committed.
          const interrupted = () =>
            changes.fail(token, new ApiError("network"));
          active.addEventListener("abort", interrupted, { once: true });
          try {
            return await work(client, csrf, active);
          } finally {
            active.removeEventListener("abort", interrupted);
          }
        },
        signal,
      );
      if (!valid()) throw new DOMException("Aborted", "AbortError");
      const recorded =
        intent.kind === "runtime-drain"
          ? changes.runtimeAccepted(token)
          : changes.succeed(token);
      return recorded ? result : undefined;
    } catch (error) {
      changes.fail(token, apiError(error));
      throw error;
    } finally {
      changes.release(token);
    }
  }

  async check(): Promise<void> {
    const signal = this.begin(checking);
    try {
      const session = await this.client.session(signal);
      if (!signal.aborted) this.update(signedIn(session));
    } catch (error) {
      if (signal.aborted) return;
      this.update(
        authenticationRequired(error)
          ? signedOut
          : { ...checking, phase: "error", error: apiError(error) },
      );
    }
  }

  async login(username: string, password: string): Promise<boolean> {
    const { passwordChangeNotice } = this.state;
    const signal = this.begin({
      ...signedOut,
      busy: true,
      passwordChangeNotice,
    });
    try {
      const session = await this.client.login(username, password, signal);
      if (signal.aborted) return false;
      this.update(signedIn(session));
      return true;
    } catch (error) {
      if (!signal.aborted)
        this.update({
          ...signedOut,
          error: apiError(error),
          passwordChangeNotice,
        });
      return false;
    }
  }

  /** Only a confirmed logout or an authentication rejection ends the session. */
  async logout(): Promise<void> {
    const { session } = this.state;
    if (!session) return;
    const signal = this.begin({ ...signedIn(session), busy: true });
    try {
      await this.client.logout(session.csrf_token, signal);
    } catch (error) {
      if (signal.aborted) return;
      if (!authenticationRequired(error)) {
        this.update({ ...signedIn(session), error: apiError(error) });
        return;
      }
    }
    if (!signal.aborted) this.update(signedOut);
  }

  /** A lost password-change reply requires a fresh login. Never resubmit it. */
  async changePassword(
    expected: SessionView,
    currentPassword: string,
    newPassword: string,
  ): Promise<void> {
    if (this.state.session !== expected || this.state.busy)
      throw new DOMException("Aborted", "AbortError");
    if (
      !validCurrentPassword(currentPassword) ||
      !validNewPassword(newPassword)
    )
      throw new ApiError("server", "invalid_password_input", 400);
    const signal = this.begin({ ...signedIn(expected), busy: true });
    try {
      await this.client.changePassword(
        currentPassword,
        newPassword,
        expected.csrf_token,
        signal,
      );
      if (!signal.aborted)
        this.update({ ...signedOut, passwordChangeNotice: "changed" });
    } catch (error) {
      if (signal.aborted) return;
      const failure = apiError(error);
      const disposition = passwordChangeDisposition(failure);
      if (disposition === "retain") {
        this.update(signedIn(expected));
        throw failure;
      }
      this.update({ ...signedOut, passwordChangeNotice: disposition });
    }
  }

  /** A previous node request must not expire a newly rotated session. */
  authenticationLost(expected: SessionView): void {
    if (this.state.session !== expected) return;
    this.cancel();
    this.update(signedOut);
  }
}
