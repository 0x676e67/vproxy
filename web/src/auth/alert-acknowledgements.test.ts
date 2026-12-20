import { expect, it } from "vitest";
import {
  AlertAcknowledgements,
  type AckIntent,
} from "./alert-acknowledgements";
import {
  ReviewJournal,
  JOURNAL_PREFIX,
  type JournalFactory,
} from "./review-journal";
import { createTestLocks, createTestStorage } from "../test/web-locks";

it("holds the original episode across tabs until release and explicit review", async () => {
  const storage = createTestStorage();
  const locks = createTestLocks();
  const factory: JournalFactory = (namespace, codec) =>
    new ReviewJournal(namespace, codec, {
      storage: () => storage,
      locks,
      listen: () => () => {},
    });
  const intent: AckIntent = {
    administratorId: "AAECAwQFBgcICQoLDA0ODw",
    nodeId: "EBESExQVFhcYGRobHB0eHw",
    episodeId: "1",
    transitionSequence: "3",
  };
  const owner = new AlertAcknowledgements(factory);
  const other = new AlertAcknowledgements(factory);
  const token = await owner.begin(intent, () => true);
  expect(token).not.toBeNull();
  const [stored] = Object.values(storage);
  expect(JSON.parse(stored).value).toEqual(intent);
  expect(stored).not.toMatch(/password|csrf|observation|payload|secret|phase/);
  expect(await other.begin(intent, () => true)).toBeNull();
  owner.unknown(token!);
  expect(owner.complete(token!)).toBe(false);
  expect(await owner.reviewed(token!, () => true)).toBe(false);
  expect(await other.begin(intent, () => true)).toBeNull();
  owner.release(token!);
  await locks.request(
    `${JOURNAL_PREFIX}alerts.scope:${intent.administratorId}:${intent.nodeId}:${intent.episodeId}`,
    () => {},
  );

  expect(other.find(intent)?.phase).toBe("unknown");
  const restored = new AlertAcknowledgements(factory);
  const row = restored.find(intent)!;
  expect(row.phase).toBe("unknown");
  expect(row.intent).toEqual(intent);
  const later = { ...intent, transitionSequence: "4" };
  expect(await restored.begin(later, () => true)).toBeNull();
  expect(await restored.reviewed(row.token, () => false)).toBe(false);
  expect(await restored.reviewed(row.token, () => true)).toBe(true);
  expect(restored.snapshot()).toEqual([]);
  expect(owner.find(intent)?.token).toBe(token);
  expect(await owner.reviewed(token!, () => true)).toBe(true);

  const next = { ...intent, episodeId: "2" };
  expect(await other.begin(next, () => false)).toBeNull();
  expect(other.find(next)).toBeNull();
});
