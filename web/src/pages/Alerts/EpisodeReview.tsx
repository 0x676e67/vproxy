import {
  Alert,
  Button,
  Card,
  Descriptions,
  Modal,
  Space,
  Tag,
  Typography,
} from "antd";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import type { AlertEpisode, UnreadAlertPage } from "../../api/alertEvents";
import { ApiError, apiError, type SessionView } from "../../api/client";
import { useManagement } from "../../auth/context";
import type { SessionController } from "../../auth/session";
import { useMessages } from "../../hooks/useMessages";
import { AlertDestination, AlertStatus, sourceItems } from "./AlertDetails";

export function recordedTime(
  value: string | null,
  locale: string,
): string | null {
  if (value === null || BigInt(value) > 8_640_000_000_000_000n) return null;
  return new Date(Number(value)).toLocaleString(locale);
}

/** Reserve every transition before sending a single request. An interrupted
 * submission keeps its review notes even if the transport later succeeds. */
export async function acknowledgeEpisodes(
  controller: SessionController,
  session: SessionView,
  selection: AlertEpisode | UnreadAlertPage,
  signal: AbortSignal,
  current: () => boolean,
) {
  const reviews = controller.alertAcknowledgements;
  const batch = "items" in selection;
  const tokens: object[] = [];
  let uncertain = false;
  const interrupted = () => {
    if (uncertain) tokens.forEach((token) => reviews.unknown(token));
  };
  signal.addEventListener("abort", interrupted, { once: true });
  try {
    for (const row of batch ? selection.items : [selection]) {
      const token = await reviews.begin(
        {
          administratorId: session.administrator.id,
          nodeId: row.node_id,
          episodeId: row.id,
          transitionSequence: row.latest_transition_sequence,
        },
        current,
      );
      if (!token) {
        if (!batch) return null;
        throw new ApiError("server", "alert_history_capacity", 503);
      }
      tokens.push(token);
    }
    if (!current()) return null;
    const result = await controller.resource(
      session,
      async (client, csrf, active) => {
        uncertain = true;
        active.addEventListener("abort", interrupted, { once: true });
        try {
          const expected_node_id = selection.node_id;
          if (batch)
            return await client.acknowledgeAlertBatch(
              {
                expected_node_id,
                items: selection.items.map((row) => ({
                  episode_id: row.id,
                  expected_transition_sequence: row.latest_transition_sequence,
                })),
              },
              csrf,
              active,
            );
          const episode = await client.acknowledgeAlertEpisode(
            selection.id,
            {
              expected_node_id,
              expected_transition_sequence:
                selection.latest_transition_sequence,
            },
            csrf,
            active,
          );
          return [episode];
        } finally {
          active.removeEventListener("abort", interrupted);
        }
      },
      signal,
    );
    if (!current()) return null;
    uncertain = false;
    return result;
  } catch (error) {
    const problem = apiError(error);
    if (
      problem.status === 409 &&
      problem.code === "alert_history_conflict" &&
      (batch || current())
    )
      uncertain = false;
    throw error;
  } finally {
    signal.removeEventListener("abort", interrupted);
    for (const token of tokens) {
      if (uncertain) reviews.unknown(token);
      else reviews.complete(token);
      reviews.release(token);
    }
  }
}

export default function EpisodeReview({
  value,
  fresh,
  blocked,
  current,
  onRead,
  onValue,
  onInvalid,
  onBusy,
}: {
  value: AlertEpisode;
  fresh: boolean;
  blocked: boolean;
  current: () => boolean;
  onRead: (id: string) => void;
  onValue: (value: AlertEpisode) => void;
  onInvalid: (error: ApiError | null) => void;
  onBusy: (value: boolean) => void;
}) {
  const { controller, state } = useManagement(),
    { t, intl } = useMessages();
  const reviews = controller.alertAcknowledgements;
  useSyncExternalStore(reviews.subscribe, reviews.snapshot);
  const actor = state.session?.administrator.id;
  const identity = actor
    ? { administratorId: actor, nodeId: value.node_id, episodeId: value.id }
    : null;
  const review = identity && reviews.find(identity);
  const latest = useRef({ value, fresh, current });
  latest.current = { value, fresh, current };
  const card = useRef<HTMLDivElement>(null);
  const mounted = useRef(false),
    pending = useRef<AbortController | null>(null);
  const [confirm, setConfirm] = useState<AlertEpisode | "finish" | null>(null);
  const finishing = confirm === "finish";
  const [working, setWorking] = useState(false);
  useEffect(() => {
    mounted.current = true;
    // The result precedes the event table, often above the selected row.
    card.current?.focus();
    return () => {
      mounted.current = false;
      pending.current?.abort();
    };
  }, []);
  const disabled = blocked || working || state.busy || !state.session || !fresh;
  const date = (time: string | null) =>
    time === null
      ? t("alertEvents.unknownTime")
      : (recordedTime(time, intl.locale) ??
        t("alertEvents.outsideDate", { value: time }));
  const session = state.session;
  const epoch = controller.generation();
  const currentEpisode = () =>
    mounted.current &&
    latest.current.value === value &&
    latest.current.fresh &&
    latest.current.current() &&
    controller.generation() === epoch &&
    controller.snapshot().session === session;
  const acknowledge = async () => {
    const snapshot = confirm;
    if (
      !snapshot ||
      snapshot !== value ||
      disabled ||
      review ||
      !session ||
      !current() ||
      pending.current
    )
      return;
    const request = new AbortController();
    pending.current = request;
    setWorking(true);
    onBusy(true);
    const belongs = () => !request.signal.aborted && currentEpisode();
    try {
      const result = await acknowledgeEpisodes(
        controller,
        session,
        snapshot,
        request.signal,
        belongs,
      );
      if (result && belongs()) onValue(result[0]);
    } catch (error) {
      if (belongs()) {
        // A lost reply already has a review. Never suggest retrying that write.
        onInvalid(identity && reviews.find(identity) ? null : apiError(error));
      }
    } finally {
      if (pending.current === request) pending.current = null;
      if (mounted.current) {
        setWorking(false);
        onBusy(false);
        setConfirm(null);
      }
    }
  };
  const finishReview = async () => {
    if (!review || disabled || review.phase !== "unknown" || !session) return;
    setWorking(true);
    onBusy(true);
    try {
      await reviews.reviewed(review.token, currentEpisode);
    } finally {
      if (mounted.current) {
        setWorking(false);
        onBusy(false);
        setConfirm(null);
      }
    }
  };
  const reason = t(`alerts.code.${value.code}`);
  const issue = reviews.issue();
  return (
    <Card
      ref={card}
      tabIndex={-1}
      size="small"
      title={`${t("alertEvents.episodeTitle")} ${value.id}`}
    >
      <Space orientation="vertical" size={12} className="full-width">
        <Typography.Text type="secondary">
          {t("alertEvents.episodeHint")}
        </Typography.Text>
        <Space wrap>
          <AlertStatus row={value} />
          <Tag>
            {t(
              value.is_acknowledged
                ? "alertEvents.acknowledged"
                : value.acknowledged_transition_sequence === null
                  ? "alertEvents.unacknowledged"
                  : "alertEvents.previousAck",
            )}
          </Tag>
        </Space>
        <Space wrap>
          <Typography.Text strong>{reason}</Typography.Text>
          <AlertDestination row={value} />
        </Space>
        <Descriptions
          size="small"
          column={{ xs: 1, sm: 2 }}
          items={[
            ...sourceItems(value, t),
            {
              key: "latest",
              label: t("alertEvents.latest"),
              children: value.latest_transition_sequence,
            },
            {
              key: "observed",
              label: t("alerts.observed"),
              children: date(value.last_observed_at_unix_ms),
            },
            ...(value.status !== "active"
              ? [
                  {
                    key: "end",
                    label: t("alerts.ended"),
                    children: date(value.ended_at_unix_ms),
                  },
                ]
              : []),
            ...(value.acknowledged_transition_sequence
              ? [
                  {
                    key: "ack",
                    label: t("alertEvents.ackSequence"),
                    children: value.acknowledged_transition_sequence,
                  },
                  {
                    key: "by",
                    label: t("alertEvents.ackBy"),
                    children: value.acknowledged_by,
                  },
                  {
                    key: "at",
                    label: t("alertEvents.ackAt"),
                    children: date(value.acknowledged_at_unix_ms),
                  },
                ]
              : []),
          ]}
        />
        {issue && (
          <Alert showIcon type="warning" title={t("alertEvents.storage")} />
        )}
        {!issue && reviews.full && !review && (
          <Alert showIcon type="warning" title={t("alertEvents.capacity")} />
        )}
        {review && (
          <Alert
            type="warning"
            showIcon
            title={t(
              review.phase === "pending"
                ? "alertEvents.confirming"
                : "alertEvents.unknown",
            )}
            description={
              <Space orientation="vertical" size={4}>
                <Typography.Text>
                  {t("alertEvents.reviewSequence", {
                    id: review.intent.transitionSequence,
                  })}
                </Typography.Text>
                {review.phase === "unknown" &&
                value.acknowledged_transition_sequence !== null &&
                BigInt(value.acknowledged_transition_sequence) >=
                  BigInt(review.intent.transitionSequence)
                  ? t("alertEvents.covered")
                  : review.phase === "unknown" &&
                      BigInt(value.latest_transition_sequence) >
                        BigInt(review.intent.transitionSequence)
                    ? t("alertEvents.advanced")
                    : undefined}
              </Space>
            }
          />
        )}
        <Space wrap>
          <Button
            disabled={blocked || working || state.busy}
            onClick={() => onRead(review?.intent.episodeId ?? value.id)}
          >
            {t(review ? "alertEvents.readOriginal" : "alerts.refresh")}
          </Button>
          {!review && !value.is_acknowledged && (
            <Button
              disabled={disabled || !!issue || reviews.full}
              onClick={() => setConfirm(value)}
            >
              {t("alertEvents.ack")}
            </Button>
          )}
          {review?.phase === "unknown" && (
            <Button disabled={disabled} onClick={() => setConfirm("finish")}>
              {t("alertEvents.finish")}
            </Button>
          )}
        </Space>
        <Modal
          open={confirm !== null}
          title={t(finishing ? "alertEvents.finish" : "alertEvents.confirm")}
          okText={t(finishing ? "alertEvents.finish" : "alertEvents.ack")}
          cancelText={t("users.cancel")}
          confirmLoading={working}
          okButtonProps={{
            disabled:
              disabled || (!finishing && (confirm !== value || !!review)),
          }}
          cancelButtonProps={{ disabled: working }}
          onOk={() => void (finishing ? finishReview() : acknowledge())}
          onCancel={() => {
            if (!working) setConfirm(null);
          }}
        >
          <Typography.Paragraph>
            {t(
              finishing ? "alertEvents.finishHint" : "alertEvents.confirmHint",
            )}
          </Typography.Paragraph>
          {confirm && !finishing && (
            <Typography.Text>
              {t("alertEvents.latest")}: {confirm.latest_transition_sequence}
            </Typography.Text>
          )}
        </Modal>
      </Space>
    </Card>
  );
}
