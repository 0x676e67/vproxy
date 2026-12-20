import { describe, expect, it } from "vitest";
import { WEBHOOK_NODE, WEBHOOK_OPERATION } from "../api/notifications.fixtures";
import { createTestLocks, createTestStorage } from "../test/web-locks";
import {
  browserJournal,
  JOURNAL_PREFIX,
  ReviewJournal,
} from "./review-journal";
import { webhookCodec, type WebhookNote } from "./webhook-review";

const note = (index = 0): WebhookNote => ({
  administratorId: String(index).padStart(21, "A") + "A",
  nodeId: WEBHOOK_NODE,
  operationId: WEBHOOK_OPERATION,
  revision: "0",
  action: "configure",
  deliveryId: null,
  attempts: null,
});
const prefix = `${JOURNAL_PREFIX}notifications.`;
const envelope = (index: number) => {
  const value = note(index);
  return { id: crypto.randomUUID(), key: webhookCodec.key(value), value };
};
const current = () => true;

function journal(storage: Storage, locks = createTestLocks()) {
  return new ReviewJournal("notifications", webhookCodec, {
    storage: () => storage,
    locks,
    listen: () => () => {},
  });
}

describe("bounded non-secret review journal", () => {
  it("blocks dispatch without browser storage and locks", async () => {
    const reviews = browserJournal("notifications", webhookCodec);
    expect(reviews.issue()).toBe("unsupported");
    expect(await reviews.acquire(note(), current)).toBeNull();
  });

  it("serializes the final slot without evicting an unresolved note", async () => {
    const storage = createTestStorage();
    const locks = createTestLocks();
    for (let index = 0; index < 31; index++) {
      const entry = envelope(index);
      storage.setItem(prefix + entry.key, JSON.stringify(entry));
    }
    const first = journal(storage, locks);
    const other = journal(storage, locks);
    const results = await Promise.all([
      first.acquire(note(31), current),
      other.acquire(note(32), current),
    ]);
    results.forEach((lease) => lease?.release());
    expect(results.filter(Boolean)).toHaveLength(1);
    expect([first.issue(), other.issue()]).toContain("capacity");
    expect(first.load()).toHaveLength(32);
    // An externally overfilled namespace is invalid, never silently truncated.
    const extra = envelope(33);
    storage.setItem(prefix + extra.key, JSON.stringify(extra));
    expect(first.load()).toEqual([]);
    expect(first.issue()).toBe("invalid");
    expect(storage.length).toBe(33);
  });

  it("rejects the whole namespace without deleting corrupt or unrelated notes", async () => {
    const storage = createTestStorage();
    const valid = envelope(0);
    const other = envelope(1);
    storage.setItem(prefix + valid.key, JSON.stringify(valid));
    for (const raw of [
      "not-json",
      JSON.stringify({ ...other, id: valid.id }),
      JSON.stringify({ ...other, id: "bad-id" }),
      JSON.stringify({ ...other, secret: "unexpected" }),
      JSON.stringify({ ...other, value: valid.value }),
      JSON.stringify(other).padEnd(4097),
    ]) {
      storage.setItem(prefix + other.key, raw);
      const reviews = journal(storage);
      expect(reviews.load()).toEqual([]);
      expect(reviews.issue()).toBe("invalid");
      expect(await reviews.acquire(note(2), current)).toBeNull();
      expect(await reviews.clear(valid.key, valid.id, current)).toBe(false);
      expect(storage.getItem(prefix + valid.key)).toBe(JSON.stringify(valid));
      expect(storage.getItem(prefix + other.key)).toBe(raw);
    }
  });

  it("keeps unrelated notes when another tab deletes names during enumeration", () => {
    const storage = createTestStorage();
    const first = envelope(0);
    const removed = envelope(1);
    const last = envelope(2);
    for (const entry of [first, removed, last])
      storage.setItem(prefix + entry.key, JSON.stringify(entry));
    const reviews = journal(
      new Proxy(storage, {
        get(target, key) {
          if (key === "getItem")
            return (name: string) => {
              const raw = target.getItem(name);
              if (name === prefix + first.key) {
                target.removeItem(name);
                target.removeItem(prefix + removed.key);
              }
              return raw;
            };
          return Reflect.get(target, key);
        },
      }),
    );
    expect(reviews.load()).toEqual([first, last]);
    expect(reviews.issue()).toBeNull();
  });

  it("does not let the live owner remove a replacement or count deletion as success", async () => {
    const storage = createTestStorage();
    const reviews = journal(storage);
    const lease = (await reviews.acquire(note(), current))!;
    const replacement = envelope(0);
    storage.setItem(prefix + lease.key, JSON.stringify(replacement));
    expect(lease.remove()).toBe(false);
    lease.release();
    expect(reviews.issue()).toBe("invalid");
    expect(journal(storage).load()).toEqual([replacement]);

    const second = (await journal(storage).acquire(note(1), current))!;
    storage.removeItem(prefix + second.key);
    expect(second.remove()).toBe(false);
    second.release();
  });

  it("refuses dispatch when a saved note cannot be read back, keeping it for review", async () => {
    const storage = createTestStorage();
    const reviews = journal(
      new Proxy(storage, {
        get(target, key) {
          if (key === "getItem" && target.length)
            throw new Error("read failed");
          return Reflect.get(target, key);
        },
      }),
    );
    expect(await reviews.acquire(note(), current)).toBeNull();
    expect(reviews.issue()).toBe("unavailable");
    expect(journal(storage).load()[0].value).toEqual(note());
  });

  it("keeps review blocked if removal leaves the note in storage", async () => {
    const storage = createTestStorage();
    const entry = envelope(0);
    storage.setItem(prefix + entry.key, JSON.stringify(entry));
    const reviews = journal(
      new Proxy(storage, {
        get(target, key) {
          return key === "removeItem" ? () => {} : Reflect.get(target, key);
        },
      }),
    );
    expect(await reviews.clear(entry.key, entry.id, current)).toBe(false);
    expect(reviews.issue()).toBe("unavailable");
    expect(journal(storage).load()).toEqual([entry]);
  });
});
