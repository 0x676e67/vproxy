import { LOCAL, targetFixture } from "../api/client.fixtures";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/error";
import { drainFixture } from "../api/runtime.fixtures";
import { serviceInput } from "../api/proxyService.fixtures";
import type { Owner } from "../api/targets";
import { createTestLocks, createTestStorage } from "../test/web-locks";
import {
  NodeChanges,
  type Intent,
  type Observation,
  type Scope,
} from "./node-changes";
import {
  JOURNAL_PREFIX,
  ReviewJournal,
  type JournalEnvironment,
  type JournalFactory,
} from "./review-journal";

const scope: Scope = {
  administratorId: "A".repeat(22),
  nodeId: LOCAL,
};
const edit: Intent = {
  kind: "target",
  action: "configure",
  targetId: "AgICAgICAgICAgICAgICAg",
  expectedRevision: "3",
};
const owner: Owner = {
  controller_node_id: null,
  epoch: "2",
};
const target = targetFixture({ node_id: edit.targetId });
const observation = (generation: number): Observation => ({
  generation,
  owner,
  target,
});

describe("in-memory node changes", () => {
  it("claims the scope before awaiting locks and ignores late reports from an earlier attempt", async () => {
    const journal = journalFixture();
    const changes = new NodeChanges(journal.factory);
    const first = changes.begin(scope, edit);
    expect(changes.find(scope)?.phase).toBe("pending");
    expect(await changes.begin(scope, edit)).toBeNull();
    const old = (await first)!;
    expect(changes.notStarted(old)).toBe(true);
    changes.release(old);
    await journal.drained();
    const token = (await changes.begin(scope, edit))!;
    expect(changes.fail(old, new ApiError("network"))).toBe(false);
    expect(changes.succeed(old)).toBe(false);
    expect(changes.find(scope)?.token).toBe(token);
    expect(changes.find(scope)?.phase).toBe("pending");
    changes.release(token);
  });

  it.each(["invalid_origin", "invalid_csrf", "authentication_required"])(
    "classifies only the reviewed 403 %s guard as rejected, still requiring review",
    async (code) => {
      const changes = new NodeChanges();
      const token = (await changes.begin(scope, edit))!;
      changes.fail(token, new ApiError("server", code, 403));
      expect(changes.find(scope)?.phase).toBe("rejected");
      expect(await changes.continue(token, 1)).toBe(false);
    },
  );

  it.each([
    new ApiError("server", "invalid_csrf", 409),
    new ApiError("server", "policy_denied", 403),
  ])("does not guess an outcome from a generic failure", async (error) => {
    const changes = new NodeChanges();
    const token = (await changes.begin(scope, edit))!;
    changes.fail(token, error);
    expect(changes.find(scope)?.phase).toBe("unknown");
  });

  it("keeps the first failure until a fresh observation in the caller's generation", async () => {
    const changes = new NodeChanges();
    const token = (await changes.begin(scope, edit))!;
    expect(changes.observe(token, observation(1))).toBe(false);
    changes.fail(token, new ApiError("network"));
    changes.fail(token, new ApiError("server", "invalid_csrf", 403));
    expect(changes.succeed(token)).toBe(false);
    expect(changes.find(scope)).toMatchObject({
      phase: "unknown",
      error: { kind: "network" },
    });
    changes.observe(token, observation(1));
    expect(await changes.continue(token, 2)).toBe(false);
    changes.invalidateObservation(token);
    expect(await changes.continue(token, 1)).toBe(false);
    changes.observe(token, observation(2));
    expect(await changes.continue(token, 2)).toBe(true);
  });
});

function journalFixture() {
  const storage = createTestStorage();
  const locks = createTestLocks();
  const listeners = new Set<() => void>();
  let unavailable = false;
  const environment: JournalEnvironment = {
    storage: () => {
      if (unavailable) throw new Error("Synthetic storage unavailable");
      return storage;
    },
    locks,
    listen: (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
  const factory: JournalFactory = (namespace, codec) =>
    new ReviewJournal(namespace, codec, environment);
  const key = (value: Scope, peer?: string) =>
    [value.administratorId, value.nodeId, peer].filter(Boolean).join(":");
  const name = (value: Scope, peer?: string) =>
    `${JOURNAL_PREFIX}nodes.${key(value, peer)}`;
  return {
    factory,
    storage,
    name,
    failStorage: () => {
      unavailable = true;
    },
    external: () => listeners.forEach((listener) => listener()),
    // Wait for the actual lock owner's finally, not an arbitrary timer.
    drained: (value: Scope = scope, peer?: string) =>
      locks.request(
        `${JOURNAL_PREFIX}nodes.scope:${key(value, peer)}`,
        () => {},
      ),
  };
}

describe("persistent node review notes", () => {
  it("restores only the exact service operation, refuses altered nodes and payloads, and never grants replay", async () => {
    const journal = journalFixture();
    const model = new NodeChanges(journal.factory);
    const { configuration: _, ...operation } = serviceInput();
    const intent: Intent = { kind: "proxy-service", operation };
    const token = (await model.begin(scope, intent))!;
    expect(model.runtimeAccepted(token)).toBe(false);
    expect(model.serviceAccepted(token)).toBe(true);
    model.release(token);
    await journal.drained();
    const restored = new NodeChanges(journal.factory);
    const note = restored.find(scope)!;
    expect(note).toMatchObject({
      phase: "unknown",
      restored: true,
      observation: null,
      intent,
    });
    expect(await restored.continue(note.token, 1)).toBe(false);
    const key = journal.name(scope);
    const raw = journal.storage.getItem(key)!;
    expect(raw).not.toMatch(/configuration|listeners|password|csrf/);
    const parsed = JSON.parse(raw);
    parsed.value.intent.operation.expected_node_id = edit.targetId;
    journal.storage.setItem(key, JSON.stringify(parsed));
    expect(new NodeChanges(journal.factory).issue()).toBe("invalid");
    parsed.value.intent.operation.expected_node_id = scope.nodeId;
    parsed.value.intent.operation.configuration = serviceInput().configuration;
    journal.storage.setItem(key, JSON.stringify(parsed));
    expect(new NodeChanges(journal.factory).issue()).toBe("invalid");
  });
  it("restores each remote drain on reload and when returning to the page", async () => {
    const journal = journalFixture();
    const model = new NodeChanges(journal.factory);
    const runtime: Intent = {
      kind: "runtime-drain",
      targetId: edit.targetId,
      targetRevision: "4",
      request: { ...drainFixture(), expected_node_id: edit.targetId },
    };
    const token = (await model.begin(scope, {
      ...runtime,
      secret: "not-stored",
      url: "https://not-stored.example",
    } as Intent))!;
    expect(model.runtimeAccepted(token)).toBe(true);
    expect(model.succeed(token)).toBe(false);
    const peer = edit.targetId;
    const name = journal.name(scope, peer);
    const raw = journal.storage.getItem(name)!;
    expect(raw).not.toMatch(/secret|url|not-stored|observation|error/);

    const restored = new NodeChanges(journal.factory);
    const note = restored.find(scope, peer)!;
    const leave = restored.subscribe(() => {});
    leave();

    const another = drainFixture(true);
    const other = (await model.begin(scope, {
      ...runtime,
      targetId: another.expected_node_id,
      request: another,
    }))!;
    model.runtimeAccepted(other);
    model.release(other);
    journal.external();
    const unsubscribe = restored.subscribe(() => {});
    expect(restored.find(scope, peer)).toBe(note);
    unsubscribe();
    expect(note).toMatchObject({
      phase: "unknown",
      restored: true,
      observation: null,
      intent: runtime,
    });
    expect(
      restored.find(scope, another.expected_node_id)?.intent,
    ).toMatchObject({ request: another });
    expect(await restored.continue(note.token, 1)).toBe(false);
    expect(await restored.begin(scope, runtime)).toBeNull();
    const registration = await restored.begin(scope, edit);
    expect(registration).not.toBeNull();
    restored.succeed(registration!);
    restored.release(registration!);
    model.release(token);
    await journal.drained(scope, peer);
    const parsed = JSON.parse(raw);
    parsed.value.intent.request.password = "forbidden";
    journal.storage.setItem(name, JSON.stringify(parsed));
    expect(new NodeChanges(journal.factory).issue()).toBe("invalid");
  });
  it("restores only non-secret intent with a new token and requires a fresh acknowledgement", async () => {
    const journal = journalFixture();
    const changes = new NodeChanges(journal.factory);
    const token = (await changes.begin(scope, {
      ...edit,
      payload: {
        password: "not-for-storage",
        origin: "https://private.example",
      },
      csrf: "not-for-storage",
    } as Intent))!;
    const key = journal.name(scope);
    changes.fail(token, new ApiError("network"));
    changes.observe(token, observation(8));
    const raw = journal.storage.getItem(key)!;
    expect(JSON.parse(raw).value).toEqual({ scope, intent: edit });
    expect(raw).not.toMatch(
      /password|origin|csrf|not-for-storage|observation|error/,
    );
    const restored = new NodeChanges(journal.factory);
    const recovered = restored.find(scope)!;
    expect(recovered).toMatchObject({
      intent: edit,
      phase: "unknown",
      restored: true,
      observation: null,
    });
    expect(recovered.token).not.toBe(token);
    expect(
      restored.find({ ...scope, administratorId: edit.targetId }),
    ).toBeNull();
    expect(await restored.continue(recovered.token, 8)).toBe(false);
    restored.observe(recovered.token, observation(9));
    expect(await restored.continue(recovered.token, 9)).toBe(false);
    changes.release(token);
    await journal.drained();
    expect(await restored.continue(recovered.token, 9, () => false)).toBe(
      false,
    );
    expect(await restored.continue(recovered.token, 9)).toBe(true);
    expect(journal.storage.getItem(key)).toBeNull();
    expect(restored.find(scope)).toBeNull();
  });

  it("retains this tab's unresolved token without clearing a replacement", async () => {
    const journal = journalFixture();
    const changes = new NodeChanges(journal.factory);
    const otherTab = new NodeChanges(journal.factory);
    const changed = vi.fn();
    const unsubscribe = changes.subscribe(changed);
    const token = (await changes.begin(scope, edit))!;
    // The owner's lock must not block a different node.
    const otherScope = { ...scope, nodeId: edit.targetId };
    const other = (await otherTab.begin(otherScope, edit))!;
    expect(await otherTab.begin(scope, edit)).toBeNull();
    expect(otherTab.succeed(other)).toBe(true);
    otherTab.release(other);
    changes.fail(token, new ApiError("network"));
    changes.release(token);
    await journal.drained();

    const name = journal.name(scope);
    const replacement = JSON.parse(journal.storage.getItem(name)!);
    replacement.id = crypto.randomUUID();
    replacement.value.intent = { ...edit, action: "pause" };
    journal.storage.setItem(name, JSON.stringify(replacement));
    changed.mockClear();
    journal.external();
    await vi.waitFor(() => expect(changed).toHaveBeenCalled());
    expect(changes.find(scope)?.token).toBe(token);
    expect(changes.find(scope)?.intent).toEqual(edit);
    changes.observe(token, observation(2));
    expect(await changes.continue(token, 2)).toBe(false);
    expect(JSON.parse(journal.storage.getItem(name)!).id).toBe(replacement.id);
    unsubscribe();
  });

  it("refuses dispatch without storage and keeps a successful server result unknown if cleanup cannot persist", async () => {
    const initial = journalFixture();
    const blocked = new NodeChanges(initial.factory);
    initial.failStorage();
    expect(await blocked.begin(scope, edit)).toBeNull();
    expect(blocked.snapshot()).toEqual([]);
    expect(blocked.issue()).toBe("unavailable");
    expect(blocked.available(scope)).toBe(false);

    const journal = journalFixture();
    const changes = new NodeChanges(journal.factory);
    const token = (await changes.begin(scope, edit))!;
    const before = journal.storage.getItem(journal.name(scope));
    journal.failStorage();
    expect(changes.succeed(token)).toBe(false);
    changes.release(token);
    expect(changes.find(scope)?.phase).toBe("unknown");
    expect(changes.issue()).toBe("unavailable");
    expect(journal.storage.getItem(journal.name(scope))).toBe(before);
  });

  it("rejects malformed node metadata without deleting it or recovering a partial intent", async () => {
    const journal = journalFixture();
    const seed = new NodeChanges(journal.factory);
    const token = await seed.begin(scope, edit);
    const name = journal.name(scope);
    const envelope = JSON.parse(journal.storage.getItem(name)!);
    seed.fail(token!, new ApiError("network"));
    seed.release(token!);
    await journal.drained();
    const malformed = [
      { ...envelope.value, payload: { password: "not-for-storage" } },
      { ...envelope.value, observation: observation(1) },
      { ...envelope.value, scope: { ...scope, nodeId: "bad-id" } },
      {
        ...envelope.value,
        intent: { ...edit, expectedRevision: "03" },
      },
      { ...envelope.value, intent: { ...edit, action: "rotate" } },
      { ...envelope.value, intent: { ...edit, action: "register" } },
      {
        ...envelope.value,
        intent: {
          kind: "owner",
          action: "takeover",
          controllerId: edit.targetId,
          expectedEpoch: "2",
        },
      },
    ];
    for (const value of malformed) {
      const raw = JSON.stringify({ ...envelope, value });
      journal.storage.setItem(name, raw);
      const changes = new NodeChanges(journal.factory);
      expect(changes.snapshot()).toEqual([]);
      expect(changes.issue()).toBe("invalid");
      expect(await changes.begin(scope, edit)).toBeNull();
      expect(journal.storage.getItem(name)).toBe(raw);
    }
  });

  it("restores an omitted note only after explicit review frees a slot", async () => {
    const journal = journalFixture();
    const changes = new NodeChanges(journal.factory);
    for (let index = 0; index < 32; index++) {
      const nodeId = String(index).padStart(21, "0") + "A";
      const token = (await changes.begin({ ...scope, nodeId }, edit))!;
      changes.fail(token, new ApiError("network"));
      changes.release(token);
    }
    const original = changes.snapshot();
    expect(original).toHaveLength(32);
    expect(await changes.begin(scope, edit)).toBeNull();

    // Other tabs can clear storage without acknowledging this tab's history.
    journal.storage.clear();
    const other = new NodeChanges(journal.factory);
    const replacement = (await other.begin(scope, edit))!;
    other.fail(replacement, new ApiError("network"));
    other.release(replacement);
    const unsubscribe = changes.subscribe(() => {});
    expect(changes.snapshot()).toBe(original);
    expect(changes.find(scope)).toBeNull();
    const old = original[0];
    changes.observe(old.token, observation(2));
    expect(await changes.continue(old.token, 2)).toBe(true);
    expect(changes.snapshot()).toHaveLength(32);
    const restored = changes.find(scope)!;
    expect(restored.phase).toBe("unknown");
    expect(await changes.continue(restored.token, 2)).toBe(false);
    changes.observe(restored.token, observation(3));
    expect(await changes.continue(restored.token, 3)).toBe(true);
    expect(journal.storage.getItem(journal.name(scope))).toBeNull();
    unsubscribe();
  });
});
