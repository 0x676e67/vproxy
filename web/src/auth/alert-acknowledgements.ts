import { canonicalId, canonicalRevision, shape } from "../api/proxy";
import { PendingReviews, type JournalFactory } from "./review-journal";

/** Original non-secret assertions only. Restoring a note never sends an acknowledgement. */
export interface AckIntent {
  administratorId: string;
  nodeId: string;
  episodeId: string;
  transitionSequence: string;
}
export interface AckReview {
  token: object;
  intent: Readonly<AckIntent>;
  phase: "pending" | "unknown";
}
const key = (
  intent: Pick<AckIntent, "administratorId" | "nodeId" | "episodeId">,
) => `${intent.administratorId}:${intent.nodeId}:${intent.episodeId}`;
const codec = {
  key,
  decode(value: unknown): Readonly<AckIntent> | null {
    try {
      shape(value, [
        "administratorId",
        "nodeId",
        "episodeId",
        "transitionSequence",
      ]);
      const { administratorId, nodeId, episodeId, transitionSequence } = value;
      if (
        !canonicalId(administratorId) ||
        !canonicalId(nodeId) ||
        !canonicalRevision(episodeId) ||
        !canonicalRevision(transitionSequence) ||
        BigInt(episodeId) > BigInt(transitionSequence)
      )
        return null;
      return Object.freeze({
        administratorId,
        nodeId,
        episodeId,
        transitionSequence,
      });
    } catch {
      return null;
    }
  },
};

/** Acknowledgements and node configuration never block one another. */
export class AlertAcknowledgements extends PendingReviews<
  Readonly<AckIntent>,
  AckReview
> {
  constructor(factory?: JournalFactory) {
    super(factory, "alerts", codec, (intent, token, restored) => ({
      token,
      intent,
      phase: restored ? "unknown" : "pending",
    }));
  }

  find(intent: Pick<AckIntent, "administratorId" | "nodeId" | "episodeId">) {
    return this.byKey(key(intent));
  }

  async begin(intent: AckIntent, current: () => boolean) {
    const note = codec.decode(intent);
    return note && this.reserve(note, current);
  }

  unknown(token: object): void {
    this.markUnknown(token);
  }

  complete(token: object): boolean {
    return this.finish(token);
  }

  /** The caller has read the exact episode and explicitly reviewed this note. */
  async reviewed(token: object, current: () => boolean) {
    const record = this.byToken(token);
    return record?.phase === "unknown" && this.clearReviewed(record, current);
  }
}
