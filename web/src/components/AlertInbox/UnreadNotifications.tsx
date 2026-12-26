import { Alert, Button, Empty, Space, Typography } from "antd";
import { Link } from "@umijs/max";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import type {
  AlertEpisode,
  UnreadAlertOptions,
  UnreadAlertPage,
} from "../../api/alertEvents";
import { ApiError, apiError, type SessionView } from "../../api/client";
import { schemas } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { useMessages } from "../../hooks/useMessages";
import { alertHistoryHref } from "../../routing/scope";
import { AlertDestination, AlertStatus } from "../../pages/Alerts/AlertDetails";
import {
  acknowledgeEpisodes,
  recordedTime,
} from "../../pages/Alerts/EpisodeReview";

/** One local inbox. Reads never acknowledge; a bulk action uses bounded,
 * exact-transition batches and the same durable unknown-result fences as the
 * history page. New transitions after the displayed watermark stay unread. */
export default function UnreadNotifications({
  onNavigate,
}: {
  onNavigate: () => void;
}) {
  const { controller, state } = useManagement(),
    { t, intl } = useMessages();
  const session = state.session,
    epoch = controller.generation();
  const reviews = controller.alertAcknowledgements;
  const notes = useSyncExternalStore(reviews.subscribe, reviews.snapshot);
  const mounted = useRef(false),
    pending = useRef<AbortController | null>(null);
  const [page, setPage] = useState<UnreadAlertPage | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const writing = busy && progress !== null;
  const belongs = () =>
    mounted.current &&
    controller.generation() === epoch &&
    controller.snapshot().session === session;
  const retained = notes.filter(
    (note) =>
      note.intent.administratorId === session?.administrator.id &&
      note.intent.nodeId === page?.node_id,
  );
  const disabled = busy || state.busy || !session;
  const unknown = retained.some((note) => note.phase === "unknown");
  const readPage = (
    active: SessionView,
    signal: AbortSignal,
    options: UnreadAlertOptions = {},
  ) =>
    controller.resource(
      active,
      async (client, _csrf, request) => {
        const node = page?.node_id ?? (await client.node(request)).node_id;
        return client.unreadAlerts(node, options, request);
      },
      signal,
    );
  const read = async (options: UnreadAlertOptions = {}) => {
    if (!session || pending.current || !belongs()) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError(null);
    setProgress(null);
    try {
      const result = await readPage(session, request.signal, options);
      if (belongs() && !request.signal.aborted) setPage(result);
    } catch (failure) {
      if (belongs() && !request.signal.aborted) setError(apiError(failure));
    } finally {
      if (pending.current === request) pending.current = null;
      if (belongs()) setBusy(false);
    }
  };
  useEffect(() => {
    mounted.current = true;
    void read();
    return () => {
      mounted.current = false;
      pending.current?.abort();
      pending.current = null;
    };
  }, [controller, epoch, session]);

  const mark = async (single?: AlertEpisode) => {
    if (disabled || pending.current || !session || !page || !belongs()) return;
    const request = new AbortController(),
      original = page;
    const valid = () => belongs() && !request.signal.aborted;
    pending.current = request;
    setBusy(true);
    setError(null);
    setProgress(0);
    let completed = 0;
    try {
      const through = original.through_sequence;
      let batch = single
        ? { ...original, items: [single], next_cursor: null }
        : await readPage(session, request.signal, { through });
      const maximum =
        schemas.AlertHistorySummary.properties.unacknowledged_count.maximum;
      while (true) {
        if (!valid()) return;
        if (completed + batch.items.length > maximum)
          throw new ApiError("format");
        if (batch.items.length) {
          const result = await acknowledgeEpisodes(
            controller,
            session,
            batch,
            request.signal,
            valid,
          );
          if (!result || !valid()) return;
          completed += result.length;
          setProgress(completed);
        }
        if (!batch.next_cursor) break;
        batch = await readPage(session, request.signal, {
          through,
          before: batch.next_cursor,
        });
      }
      if (valid()) {
        const fresh = await readPage(session, request.signal);
        if (valid()) setPage(fresh);
      }
    } catch (failure) {
      if (valid()) setError(apiError(failure));
    } finally {
      if (pending.current === request) pending.current = null;
      if (belongs()) setBusy(false);
    }
  };
  return (
    <Space orientation="vertical" size={16} className="full-width">
      <div className="notification-toolbar">
        <Link to={alertHistoryHref()} onClick={onNavigate}>
          {t("inbox.history")}
        </Link>
        <Button
          onClick={() => void read()}
          disabled={disabled}
          loading={busy && !writing}
        >
          {t("users.refresh")}
        </Button>
        <Button
          type="primary"
          disabled={
            disabled || !!error || !page?.items.length || retained.length > 0
          }
          onClick={() => void mark()}
        >
          {t("inbox.markAll")}
        </Button>
      </div>
      <Typography.Text type="secondary">{t("inbox.readHint")}</Typography.Text>
      {progress !== null && (progress > 0 || !error) && (
        <Typography.Text role="status">
          {writing && !progress
            ? t("alertEvents.confirming")
            : t("inbox.progress", { count: progress })}
        </Typography.Text>
      )}
      {error && (!unknown || progress === null) && (
        <Alert showIcon type="warning" title={t(errorMessage(error))} />
      )}
      {retained.length > 0 && !writing && (
        <Alert
          showIcon
          type="warning"
          title={t(unknown ? "alertEvents.unknown" : "alertEvents.confirming")}
          action={
            <Link to={alertHistoryHref()} onClick={onNavigate}>
              {t("inbox.review")}
            </Link>
          }
        />
      )}
      {!busy && !error && page?.items.length === 0 && (
        <Empty description={t("inbox.empty")} />
      )}
      <ul
        className="notification-list"
        aria-label={t("inbox.unread")}
        aria-busy={busy}
      >
        {!error &&
          page?.items.map((row) => (
            <li key={row.id}>
              <Space wrap className="notification-heading">
                <AlertStatus row={row} />
                <Typography.Text strong>
                  {t(`alerts.code.${row.code}`)}
                </Typography.Text>
              </Space>
              <Space wrap>
                <Typography.Text
                  type="secondary"
                  className="managed-identifier"
                >
                  {row.origin_node_id}
                  {row.resource_id ? ` / ${row.resource_id}` : ""}
                </Typography.Text>
                <Typography.Text type="secondary">
                  {recordedTime(
                    row.status === "active"
                      ? row.last_observed_at_unix_ms
                      : row.ended_at_unix_ms,
                    intl.locale,
                  ) ?? t("alertEvents.unknownTime")}
                </Typography.Text>
              </Space>
              <div className="notification-toolbar">
                <Link
                  to={alertHistoryHref(null, row.latest_transition_sequence)}
                  onClick={onNavigate}
                >
                  {t("inbox.details", { id: row.latest_transition_sequence })}
                </Link>
                <AlertDestination row={row} onNavigate={onNavigate} />
                <Button
                  disabled={
                    disabled ||
                    retained.some((note) => note.intent.episodeId === row.id)
                  }
                  onClick={() => void mark(row)}
                >
                  {t("alertEvents.ack")}
                </Button>
              </div>
            </li>
          ))}
      </ul>
      {!error && page?.next_cursor && (
        <Button
          disabled={disabled}
          onClick={() =>
            void read({
              before: page.next_cursor!,
              through: page.through_sequence,
            })
          }
        >
          {t("inbox.older")}
        </Button>
      )}
    </Space>
  );
}
