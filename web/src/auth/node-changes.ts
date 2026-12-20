import { ApiError, changeUnknown } from "../api/error";
import { canonicalId, canonicalRevision, shape } from "../api/proxy";
import { drainRequest, type DrainRequest } from "../api/runtime";
import { serviceOperation, type ServiceOperation } from "../api/proxyService";
import type { Owner, Target } from "../api/targets";
import {
  PendingReviews,
  type JournalCodec,
  type JournalFactory,
} from "./review-journal";

export type Scope = Readonly<{
  administratorId: string;
  nodeId: string;
}>;

export type Intent = Readonly<
  | { kind: "proxy-service"; operation: Readonly<ServiceOperation> }
  | {
      kind: "runtime-drain";
      targetId: string | null;
      targetRevision: string | null;
      request: Readonly<DrainRequest>;
    }
  | {
      kind: "target";
      action:
        "configure" | "register" | "pause" | "resume" | "reactivate" | "retire";
      targetId: string;
      expectedRevision: string | null;
    }
  | {
      kind: "owner";
      action: "grant" | "takeover";
      controllerId: string | null;
      expectedEpoch: string;
    }
>;

/** An in-memory object identity, not a server operation ID or replay key. */
export type Token = object;

export type Observation = Readonly<{
  generation: number;
  owner: Readonly<Owner>;
  target: Readonly<Target> | null;
}>;

export type NodeChange = Readonly<{
  token: Token;
  scope: Scope;
  intent: Intent;
  phase: "pending" | "unknown" | "rejected";
  error: ApiError | null;
  observation: Observation | null;
  restored: boolean;
}>;

type Note = Pick<NodeChange, "scope" | "intent">;

// Registration and service changes affect this controller. A remote drain
// belongs to the selected peer, even while its registration is paused.
const drainPeer = (intent: Intent) =>
  intent.kind === "runtime-drain" ? intent.targetId : null;

const scopeKey = (scope: Scope, peer: string | null): string => {
  const controller = `${scope.administratorId}:${scope.nodeId}`;
  return peer === null ? controller : `${controller}:${peer}`;
};

function copyIntent(intent: Intent): Intent {
  if (intent.kind === "proxy-service")
    return Object.freeze({
      kind: intent.kind,
      operation: Object.freeze(serviceOperation(intent.operation)),
    });
  if (intent.kind === "runtime-drain")
    return Object.freeze({
      kind: intent.kind,
      targetId: intent.targetId,
      targetRevision: intent.targetRevision,
      request: Object.freeze(drainRequest(intent.request)),
    });
  return Object.freeze(
    intent.kind === "target"
      ? {
          kind: intent.kind,
          action: intent.action,
          targetId: intent.targetId,
          expectedRevision: intent.expectedRevision,
        }
      : {
          kind: intent.kind,
          action: intent.action,
          controllerId: intent.controllerId,
          expectedEpoch: intent.expectedEpoch,
        },
  );
}

/** Browser data is a reminder, not authority. Reject unknown fields rather
 * than retaining a form, response body, secret or old read observation. */
const codec: JournalCodec<Note> = {
  key: ({ scope, intent }) => scopeKey(scope, drainPeer(intent)),
  decode(value) {
    try {
      shape(value, ["scope", "intent"]);
      shape(value.scope, ["administratorId", "nodeId"]);
      if (
        !canonicalId(value.scope.administratorId) ||
        !canonicalId(value.scope.nodeId)
      )
        return null;
      const intent = value.intent;
      if (typeof intent !== "object" || intent === null) return null;
      let decoded: NodeChange["intent"];
      if ("kind" in intent && intent.kind === "proxy-service") {
        shape(value.intent, ["kind", "operation"]);
        const operation = serviceOperation(value.intent.operation);
        if (operation.expected_node_id !== value.scope.nodeId) return null;
        decoded = Object.freeze({
          kind: "proxy-service",
          operation: Object.freeze(operation),
        });
      } else if ("kind" in intent && intent.kind === "runtime-drain") {
        shape(value.intent, ["kind", "targetId", "targetRevision", "request"]);
        const runtime = value.intent;
        const request = drainRequest(runtime.request);
        if (
          runtime.targetId === null
            ? runtime.targetRevision !== null ||
              request.expected_node_id !== value.scope.nodeId
            : !canonicalId(runtime.targetId) ||
              !canonicalRevision(runtime.targetRevision) ||
              runtime.targetId !== request.expected_node_id
        )
          return null;
        decoded = Object.freeze({
          kind: "runtime-drain",
          targetId: runtime.targetId as string | null,
          targetRevision: runtime.targetRevision as string | null,
          request: Object.freeze(request),
        });
      } else if ("kind" in intent && intent.kind === "target") {
        shape(value.intent, ["kind", "action", "targetId", "expectedRevision"]);
        const target = value.intent;
        const action = target.action;
        if (
          !canonicalId(target.targetId) ||
          (action !== "configure" &&
            action !== "register" &&
            action !== "pause" &&
            action !== "resume" &&
            action !== "reactivate" &&
            action !== "retire")
        )
          return null;
        let expectedRevision: string | null;
        if (action === "register") {
          if (target.expectedRevision !== null) return null;
          expectedRevision = null;
        } else {
          if (!canonicalRevision(target.expectedRevision)) return null;
          expectedRevision = target.expectedRevision;
        }
        decoded = Object.freeze({
          kind: "target",
          action,
          targetId: target.targetId,
          expectedRevision,
        });
      } else {
        shape(value.intent, [
          "kind",
          "action",
          "controllerId",
          "expectedEpoch",
        ]);
        const owner = value.intent;
        if (owner.kind !== "owner" || !canonicalRevision(owner.expectedEpoch))
          return null;
        if (owner.action === "grant" && canonicalId(owner.controllerId)) {
          decoded = Object.freeze({
            kind: "owner",
            action: "grant",
            controllerId: owner.controllerId,
            expectedEpoch: owner.expectedEpoch,
          });
        } else if (owner.action === "takeover" && owner.controllerId === null) {
          decoded = Object.freeze({
            kind: "owner",
            action: "takeover",
            controllerId: null,
            expectedEpoch: owner.expectedEpoch,
          });
        } else return null;
      }
      return Object.freeze({
        scope: Object.freeze({
          administratorId: value.scope.administratorId,
          nodeId: value.scope.nodeId,
        }),
        intent: decoded,
      });
    } catch {
      return null;
    }
  },
};

/** Only these request guards are known to reject before admitting the write. */
function rejectedBeforeWrite(error: ApiError): boolean {
  return (
    error.kind === "server" &&
    error.status === 403 &&
    (error.code === "invalid_origin" ||
      error.code === "invalid_csrf" ||
      error.code === "authentication_required")
  );
}

/** Node review additionally requires an observation from the same session. */
export class NodeChanges extends PendingReviews<Note, NodeChange> {
  constructor(factory?: JournalFactory) {
    super(factory, "nodes", codec, (note, token, restored) => ({
      ...note,
      token,
      phase: restored ? "unknown" : "pending",
      error: null,
      observation: null,
      restored,
    }));
  }

  find(scope: Scope, peer: string | null = null) {
    return this.byKey(scopeKey(scope, peer));
  }

  pendingDrains(scope: Scope): (string | null)[] {
    return this.snapshot().flatMap(({ scope: owner, intent }) =>
      owner.administratorId === scope.administratorId &&
      owner.nodeId === scope.nodeId &&
      intent.kind === "runtime-drain"
        ? [intent.targetId]
        : [],
    );
  }

  available(scope: Scope, peer: string | null = null) {
    return this.canReserve(scopeKey(scope, peer));
  }

  begin(scope: Scope, intent: Intent, current = () => true) {
    return this.reserve(
      {
        scope: Object.freeze({
          administratorId: scope.administratorId,
          nodeId: scope.nodeId,
        }),
        intent: copyIntent(intent),
      },
      current,
    );
  }

  /** A late success cannot erase a record already classified as uncertain. */
  succeed(token: Token): boolean {
    return this.finish(token);
  }

  fail(token: Token, error: ApiError): boolean {
    // A refused drain was never accepted. There is no request to look up.
    const intent = this.byToken(token)?.intent;
    if (intent?.kind === "runtime-drain" && !changeUnknown(error))
      return this.finish(token);
    return this.update(token, (record) => {
      if (record.phase !== "pending") return record;
      return {
        ...record,
        phase: rejectedBeforeWrite(error) ? "rejected" : "unknown",
        error: Object.freeze(
          new ApiError(error.kind, error.code, error.status),
        ),
        observation: null,
      };
    });
  }

  /** A 202 retains the exact non-secret request, not proof that drain finished. */
  runtimeAccepted(token: Token): boolean {
    return this.accepted(token, "runtime-drain");
  }

  serviceAccepted(token: Token): boolean {
    return this.accepted(token, "proxy-service");
  }

  private accepted(
    token: Token,
    kind: "runtime-drain" | "proxy-service",
  ): boolean {
    return this.byToken(token)?.intent.kind === kind && this.markUnknown(token);
  }

  /** Call only when the actual work callback was never entered. Cancellation
   * after dispatch is not proof of this and must use fail instead. */
  notStarted(token: Token): boolean {
    return this.finish(token);
  }

  /** The caller must supply a fresh, identity-checked read, never a list row
   * inferred to prove the earlier request's outcome or ownership. */
  observe(token: Token, observation: Observation): boolean {
    return this.update(token, (record) =>
      record.phase === "pending"
        ? record
        : {
            ...record,
            observation: Object.freeze({
              generation: observation.generation,
              owner: Object.freeze({ ...observation.owner }),
              target:
                observation.target === null
                  ? null
                  : Object.freeze({ ...observation.target }),
            }),
          },
    );
  }

  invalidateObservation(token: Token): boolean {
    return this.update(token, (record) =>
      record.observation === null ? record : { ...record, observation: null },
    );
  }

  /** Explicit acknowledgement permits a new intent, never a replay. A caller
   * in another generation must first obtain its own fresh observation. */
  async continue(
    token: Token,
    generation: number,
    current = () => true,
  ): Promise<boolean> {
    const record = this.byToken(token);
    if (
      !record ||
      record.phase === "pending" ||
      record.observation?.generation !== generation
    )
      return false;
    return this.clearReviewed(record, current);
  }
}
