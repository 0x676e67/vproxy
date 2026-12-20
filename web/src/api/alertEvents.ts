import { decode, queries, schemas, type Query, type Schema } from "./contract";
import { ApiError } from "./error";
import { validSocket } from "./routing";

export type AlertEvent = Schema<"AlertHistoryEvent">;
export type AlertEpisode = Schema<"AlertHistoryEpisode">;
export type AlertEventPage = Schema<"AlertHistoryPage">;
export type AlertSummary = Schema<"AlertHistorySummary">;
export type AlertAcknowledgementInput =
  Schema<"AlertHistoryAcknowledgementInput">;
export type UnreadAlertPage = Schema<"AlertUnreadPage">;
export type AlertAcknowledgementBatch = Schema<"AlertAcknowledgementBatch">;
export type EventTransition = AlertEvent["transition"];

export type AlertEventOptions = Query<"/alert-events">;
export type UnreadAlertOptions = Query<"/alert-episodes">;

/** History belongs to the observer. A remote incident can have a different origin. */
function checkObservation(item: AlertEvent | AlertEpisode, node: string) {
  if (
    item.node_id !== node ||
    (item.kind === "remote_observation" && item.origin_node_id === node) ||
    (item.check === "tcp" && !validSocket(item.target))
  )
    throw new ApiError("format");
}

function checkEvent(item: AlertEvent, node: string) {
  checkObservation(item, node);
  const acknowledged = item.acknowledged_transition_sequence;
  if (
    BigInt(item.episode_id) > BigInt(item.sequence) ||
    (item.transition === "opened" && item.episode_id !== item.sequence) ||
    (acknowledged !== null &&
      (BigInt(acknowledged) < BigInt(item.episode_id) ||
        BigInt(acknowledged) >= BigInt(item.sequence)))
  )
    throw new ApiError("format");
}

export function alertEvent(
  event: AlertEvent,
  node: string,
  exact?: string,
): AlertEvent {
  checkEvent(event, node);
  if (exact !== undefined && event.sequence !== exact)
    throw new ApiError("format");
  return event;
}

function checkEpisode(item: AlertEpisode, node: string) {
  checkObservation(item, node);
  const acknowledged = item.acknowledged_transition_sequence;
  const latest = item.latest_transition_sequence;
  if (
    BigInt(item.id) > BigInt(latest) ||
    item.is_acknowledged !== (acknowledged === latest) ||
    (acknowledged !== null &&
      (BigInt(acknowledged) < BigInt(item.id) ||
        BigInt(acknowledged) > BigInt(latest) ||
        item.acknowledgement_event_sequence === null ||
        BigInt(item.acknowledgement_event_sequence) <= BigInt(acknowledged)))
  )
    throw new ApiError("format");
}

export function alertEpisode(
  episode: AlertEpisode,
  node: string,
  exact: string,
): AlertEpisode {
  checkEpisode(episode, node);
  if (episode.id !== exact) throw new ApiError("format");
  return episode;
}

export function alertEventPage(
  page: AlertEventPage,
  node: string,
  options: AlertEventOptions,
): AlertEventPage {
  const { items, next_cursor, oldest_sequence } = page;
  const limit = options.limit ?? queries["/alert-events"].limit.default;
  const last = items.at(-1);
  if (
    page.node_id !== node ||
    items.length > limit ||
    (last &&
      (oldest_sequence === null ||
        BigInt(last.sequence) < BigInt(oldest_sequence))) ||
    (next_cursor !== null &&
      (items.length !== limit || last?.sequence !== next_cursor))
  )
    throw new ApiError("format");
  let before = options.before;
  for (const item of items) {
    checkEvent(item, node);
    if (
      (before !== undefined && BigInt(item.sequence) >= BigInt(before)) ||
      (options.origin_node_id !== undefined &&
        item.origin_node_id !== options.origin_node_id) ||
      (options.episode_id !== undefined &&
        item.episode_id !== options.episode_id)
    )
      throw new ApiError("format");
    before = item.sequence;
  }
  return page;
}

export function alertSummary(
  summary: AlertSummary,
  node?: string,
): AlertSummary {
  if (
    (node !== undefined && summary.node_id !== node) ||
    summary.unacknowledged_count > summary.retained_episode_count ||
    (summary.retained_event_count === 0) !== (summary.oldest_sequence === null)
  )
    throw new ApiError("format");
  return summary;
}

/** All unread pages in one batch share the same upper sequence. */
export function unreadAlertPage(
  page: UnreadAlertPage,
  node: string,
  options: UnreadAlertOptions,
): UnreadAlertPage {
  const { items, next_cursor, through_sequence } = page;
  if (
    page.node_id !== node ||
    (options.through !== undefined && through_sequence !== options.through) ||
    (next_cursor !== null &&
      (items.length !== schemas.AlertUnreadPage.properties.items.maxItems ||
        next_cursor !== items.at(-1)?.id))
  )
    throw new ApiError("format");
  let before = options.before;
  for (const item of items) {
    checkEpisode(item, node);
    if (
      item.is_acknowledged ||
      BigInt(item.latest_transition_sequence) > BigInt(through_sequence) ||
      (before !== undefined && BigInt(item.id) >= BigInt(before))
    )
      throw new ApiError("format");
    before = item.id;
  }
  return page;
}

export function alertAcknowledgementBatch(
  value: AlertAcknowledgementBatch,
): AlertAcknowledgementBatch {
  const { expected_node_id, items } = decode(
    "AlertAcknowledgementBatch",
    value,
  );
  if (
    new Set(items.map((item) => item.episode_id)).size !== items.length ||
    items.some(
      (item) =>
        BigInt(item.episode_id) > BigInt(item.expected_transition_sequence),
    )
  )
    throw new ApiError("format");
  return { expected_node_id, items: items.map((item) => ({ ...item })) };
}

export function alertAcknowledgementResult(
  { node_id, items }: Schema<"AlertAcknowledgementBatchResult">,
  input: AlertAcknowledgementBatch,
): AlertEpisode[] {
  if (node_id !== input.expected_node_id || items.length !== input.items.length)
    throw new ApiError("format");
  for (const [index, item] of items.entries()) {
    checkEpisode(item, node_id);
    const intent = input.items[index];
    if (
      item.id !== intent.episode_id ||
      !item.is_acknowledged ||
      item.latest_transition_sequence !== intent.expected_transition_sequence
    )
      throw new ApiError("format");
  }
  return items;
}
