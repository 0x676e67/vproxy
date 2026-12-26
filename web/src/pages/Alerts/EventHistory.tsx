import {
  Alert,
  Button,
  Card,
  Descriptions,
  Empty,
  Input,
  Modal,
  Space,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import Table from "../../components/DataTable";
import { Link } from "@umijs/max";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type {
  AlertEvent,
  AlertEventPage,
  AlertEpisode,
} from "../../api/alertEvents";
import { apiError, type ApiError } from "../../api/client";
import { schemas } from "../../api/contract";
import { canonicalRevision } from "../../api/proxy";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { alertHistoryHref, scopeHref } from "../../routing/scope";
import { useScopeNavigation } from "../../routing/ScopeNavigation";
import type { AckReview } from "../../auth/alert-acknowledgements";
import { useMessages } from "../../hooks/useMessages";
import EpisodeReview, { recordedTime } from "./EpisodeReview";
import { AlertDestination, sourceItems } from "./AlertDetails";

export default function EventHistory({
  origin,
  initialEvent,
}: {
  origin: string | null;
  initialEvent: string | null;
}) {
  const { controller, state } = useManagement(),
    { t, intl } = useMessages();
  const select = useScopeNavigation();
  const epoch = controller.generation(),
    session = state.session;
  const binding = useMemo(
    () => ({ epoch, session, origin, initialEvent }),
    [epoch, session, origin, initialEvent],
  );
  type MissingRead = { review: AckReview };
  const latest = useRef(binding);
  latest.current = binding;
  const mounted = useRef(false);
  const pending = useRef<AbortController | null>(null);
  const local = useRef<{ epoch: number; node: string } | null>(null);
  const missingRead = useRef<MissingRead | null>(null);
  const [view, setView] = useState<{
    binding: typeof binding;
    node: string | null;
    missing: MissingRead | null;
    page: AlertEventPage | null;
    event: AlertEvent | null;
    episode: AlertEpisode | null;
    fresh: boolean;
    path: (string | undefined)[];
    loading: boolean;
    error: ApiError | null;
  } | null>(null);
  const [writeBinding, setWriteBinding] = useState<typeof binding | null>(null),
    [idInput, setIdInput] = useState(initialEvent ?? ""),
    [invalid, setInvalid] = useState(false),
    [finishMissing, setFinishMissing] = useState<MissingRead | null>(null);
  const writing = writeBinding === binding;
  const current = view?.binding === binding ? view : null;
  const reviews = controller.alertAcknowledgements;
  const notes = useSyncExternalStore(reviews.subscribe, reviews.snapshot);
  const readBlocked =
    state.busy ||
    state.phase !== "authenticated" ||
    writing ||
    !!current?.loading;
  const belongs = () =>
    mounted.current &&
    latest.current === binding &&
    controller.generation() === epoch &&
    controller.snapshot().session === session;
  const validMissing = (proof: MissingRead) =>
    belongs() &&
    current?.missing === proof &&
    missingRead.current === proof &&
    reviews.find(proof.review.intent) === proof.review;

  type Query =
    | { path: (string | undefined)[] }
    | { sequence: string }
    | { episodeId: string };
  const read = async (query: Query) => {
    if (!session || readBlocked || pending.current || !belongs()) return;
    const request = new AbortController();
    pending.current = request;
    missingRead.current = null;
    setFinishMissing(null);
    const valid = () => belongs() && pending.current === request;
    const start = {
      binding,
      node: local.current?.epoch === epoch ? local.current.node : null,
      page: current?.page ?? null,
      event: current?.event ?? null,
      episode: current?.episode ?? null,
      path: "path" in query ? query.path : (current?.path ?? [undefined]),
      missing: null,
      fresh: false,
      loading: true,
      error: null,
    };
    setView(start);
    // Only the original episode's own typed 404 can end an unknown review.
    const original =
      "episodeId" in query && start.node
        ? reviews.find({
            administratorId: session.administrator.id,
            nodeId: start.node,
            episodeId: query.episodeId,
          })
        : null;
    try {
      const result = await controller.resource(
        session,
        async (client, _csrf, signal) => {
          const node = start.node ?? (await client.node(signal)).node_id;
          if (valid()) local.current = { epoch, node };
          if ("episodeId" in query) {
            const episode = await client.alertEpisode(
              node,
              query.episodeId,
              signal,
            );
            return { node, episode, fresh: true };
          }
          if ("sequence" in query) {
            const event = await client.alertEvent(node, query.sequence, signal);
            return { node, event, page: null, episode: null };
          }
          const page = await client.alertEvents(
            node,
            {
              before: query.path.at(-1),
              limit: 10,
              origin_node_id: origin ?? undefined,
            },
            signal,
          );
          return { node, page, event: null, episode: null };
        },
        request.signal,
      );
      if (valid()) setView({ ...start, ...result, loading: false });
    } catch (error) {
      if (!valid()) return;
      const problem = apiError(error);
      if (
        original?.phase === "unknown" &&
        problem.status === 404 &&
        problem.code === "alert_history_not_queryable"
      )
        missingRead.current = { review: original };
      setView({
        ...start,
        node: local.current?.epoch === epoch ? local.current.node : null,
        missing: missingRead.current,
        loading: false,
        error: problem,
      });
    } finally {
      if (pending.current === request) pending.current = null;
    }
  };
  const lookup = () => {
    if (!canonicalRevision(idInput)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    if (idInput === initialEvent) return read({ sequence: idInput });
    return select(alertHistoryHref(origin, idInput));
  };
  const finishMissingReview = async () => {
    if (!finishMissing || readBlocked || !validMissing(finishMissing)) return;
    setWriteBinding(binding);
    try {
      await reviews.reviewed(finishMissing.review.token, () =>
        validMissing(finishMissing),
      );
    } finally {
      if (belongs()) {
        setWriteBinding(null);
        setFinishMissing(null);
      }
    }
  };
  useEffect(() => {
    mounted.current = true;
    if (initialEvent) void read({ sequence: initialEvent });
    else void read({ path: [undefined] });
    return () => {
      mounted.current = false;
      pending.current?.abort();
      pending.current = null;
    };
  }, [binding]);
  const time = (value: string | null) =>
    value === null
      ? t("alertEvents.unknownTime")
      : (recordedTime(value, intl.locale) ??
        t("alertEvents.outsideDate", { value }));
  const reason = (event: AlertEvent) => t(`alerts.code.${event.code}`);
  const transition = (event: AlertEvent) => {
    if (event.end_reason) return t(`alertEvents.end.${event.end_reason}`);
    if (event.transition === "opened" && event.kind === "traffic_continuity")
      return t("alertEvents.historyRisk");
    if (event.acknowledged_transition_sequence)
      return t("alertEvents.transition.acknowledged", {
        id: event.acknowledged_transition_sequence,
      });
    return t(`alertEvents.transition.${event.transition}`);
  };
  const columns: ColumnsType<AlertEvent> = [
    {
      title: t("alertEvents.transition"),
      render: (_, row) => (
        <Space wrap>
          <Link to={alertHistoryHref(origin, row.sequence)}>
            {t("inbox.details", { id: row.sequence })}
          </Link>
          {transition(row)}
        </Space>
      ),
    },
    {
      title: t("alerts.kind"),
      render: (_, row) => (
        <Space orientation="vertical" size={4}>
          <Typography.Text strong>{reason(row)}</Typography.Text>
          <Typography.Text type="secondary">
            {t(`alerts.kind.${row.kind}`)}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t("alerts.subject"),
      render: (_, row) => (
        <Space orientation="vertical" size={4}>
          <Typography.Text code>{row.origin_node_id}</Typography.Text>
          {row.origin_node_id !== row.node_id && (
            <Space orientation="vertical" size={4}>
              <Typography.Text type="secondary">
                {t("alerts.foreignObservation")}
              </Typography.Text>
              <Link to={scopeHref("/alerts", row.origin_node_id)}>
                {t("alerts.sourceNode")}
              </Link>
            </Space>
          )}
          {row.resource_id && (
            <Typography.Text code>{row.resource_id}</Typography.Text>
          )}
        </Space>
      ),
    },
    {
      title: t("alertEvents.recorded"),
      render: (_, row) => time(row.recorded_at_unix_ms),
    },
    {
      title: t("alerts.action"),
      render: (_, row) => (
        <Button
          size="small"
          disabled={readBlocked}
          onClick={() => void read({ episodeId: row.episode_id })}
        >
          {t("alertEvents.openEpisode")}
        </Button>
      ),
    },
  ];
  const episode =
    current?.episode &&
    current.missing?.review.intent.episodeId !== current.episode.id
      ? current.episode
      : null;
  const listAction = t(
    initialEvent ? "alertEvents.back" : "alertEvents.refresh",
  );
  const retained = notes.filter(
    (note) =>
      note.intent.administratorId === session?.administrator.id &&
      note.intent.nodeId === current?.node &&
      note.intent.episodeId !== episode?.id,
  );
  return (
    <Space orientation="vertical" size={16} className="full-width">
      <Typography.Text type="secondary">
        {t("alertEvents.scope")}
      </Typography.Text>
      {current?.page?.trimmed !== undefined && current.page.trimmed !== "0" && (
        <Alert showIcon type="warning" title={t("alertEvents.trimmed")} />
      )}
      <div className="management-filter-bar">
        <Button
          aria-label={listAction}
          aria-busy={!!current?.loading}
          loading={!!current?.loading}
          disabled={readBlocked}
          onClick={() =>
            initialEvent
              ? select(alertHistoryHref(origin))
              : void read({ path: [undefined] })
          }
        >
          {listAction}
        </Button>
        <Space.Compact className="management-id-lookup">
          <Input
            aria-label={t("alertEvents.eventId")}
            placeholder={t("alertEvents.eventId")}
            inputMode="numeric"
            value={idInput}
            maxLength={schemas.Revision.maxLength}
            status={invalid ? "error" : undefined}
            disabled={readBlocked}
            onChange={(event) => {
              setIdInput(event.target.value);
              setInvalid(false);
            }}
            onPressEnter={() => void lookup()}
          />
          <Button disabled={readBlocked} onClick={() => void lookup()}>
            {t("alertEvents.lookup")}
          </Button>
        </Space.Compact>
      </div>
      {invalid && (
        <Typography.Text type="danger">
          {t("alertEvents.invalidId")}
        </Typography.Text>
      )}
      {current?.error && (
        <Alert
          showIcon
          type="warning"
          title={t(
            current.error.code === "alert_history_not_queryable"
              ? "alertEvents.missing"
              : errorMessage(current.error),
          )}
        />
      )}
      {(["unknown", "pending"] as const).map((phase) => {
        const group = retained.filter((note) => note.phase === phase);
        if (!group.length) return null;
        return (
          <Alert
            key={phase}
            showIcon
            type="warning"
            title={t(
              phase === "pending"
                ? "alertEvents.confirming"
                : "alertEvents.unknown",
            )}
            description={
              <Space orientation="vertical" size={8}>
                {group.map((note) => (
                  <Space wrap key={note.intent.episodeId}>
                    <Typography.Text>
                      {t("alertEvents.episode")} {note.intent.episodeId} ·{" "}
                      {t("alertEvents.reviewSequence", {
                        id: note.intent.transitionSequence,
                      })}
                    </Typography.Text>
                    <Button
                      disabled={readBlocked}
                      onClick={() =>
                        void read({ episodeId: note.intent.episodeId })
                      }
                    >
                      {t("alertEvents.readOriginal")}
                    </Button>
                    {current?.missing?.review === note && (
                      <Space orientation="vertical" size={8}>
                        <Typography.Text>
                          {t("alertEvents.missingReview")}
                        </Typography.Text>
                        <Button
                          disabled={readBlocked}
                          onClick={() => setFinishMissing(current.missing)}
                        >
                          {t("alertEvents.finish")}
                        </Button>
                      </Space>
                    )}
                  </Space>
                ))}
              </Space>
            }
          />
        );
      })}
      {current?.event && (
        <Card
          size="small"
          title={t("inbox.details", { id: current.event.sequence })}
        >
          <Space orientation="vertical" className="full-width">
            <Typography.Text>
              {transition(current.event)} ·{" "}
              <strong>{reason(current.event)}</strong>
            </Typography.Text>
            <Descriptions
              column={{ xs: 1, sm: 2 }}
              size="small"
              items={[
                ...(episode?.id === current.event.episode_id
                  ? []
                  : sourceItems(current.event, t)),
                {
                  key: "episode",
                  label: t("alertEvents.episode"),
                  children: current.event.episode_id,
                },
                {
                  key: "observed",
                  label: t("alertEvents.changedAt"),
                  children: time(current.event.observed_at_unix_ms),
                },
                {
                  key: "recorded",
                  label: t("alertEvents.recorded"),
                  children: time(current.event.recorded_at_unix_ms),
                },
                ...(current.event.administrator_id
                  ? [
                      {
                        key: "actor",
                        label: t("alertEvents.ackBy"),
                        children: (
                          <Typography.Text code>
                            {current.event.administrator_id}
                          </Typography.Text>
                        ),
                      },
                    ]
                  : []),
              ]}
            />
            {episode?.id !== current.event.episode_id && (
              <Space wrap>
                <AlertDestination row={current.event} />
                <Button
                  disabled={readBlocked}
                  onClick={() => {
                    if (current.event)
                      void read({ episodeId: current.event.episode_id });
                  }}
                >
                  {t("alertEvents.openEpisode")}
                </Button>
              </Space>
            )}
          </Space>
        </Card>
      )}
      {episode && current && (
        <EpisodeReview
          key={`${epoch}:${episode.node_id}:${episode.id}`}
          value={episode}
          fresh={current.fresh}
          blocked={!!current.loading}
          current={belongs}
          onRead={(id) => void read({ episodeId: id })}
          onValue={(value) =>
            setView((previous) =>
              previous?.binding === binding
                ? { ...previous, episode: value, fresh: true, error: null }
                : previous,
            )
          }
          onInvalid={(error) =>
            setView((previous) =>
              previous?.binding === binding
                ? { ...previous, fresh: false, error }
                : previous,
            )
          }
          onBusy={(value) => setWriteBinding(value ? binding : null)}
        />
      )}
      <Modal
        open={finishMissing !== null && validMissing(finishMissing)}
        title={t("alertEvents.finish")}
        okText={t("alertEvents.finish")}
        cancelText={t("users.cancel")}
        confirmLoading={writing}
        okButtonProps={{ disabled: readBlocked }}
        cancelButtonProps={{ disabled: writing }}
        onOk={() => void finishMissingReview()}
        onCancel={() => {
          if (!writing) setFinishMissing(null);
        }}
      >
        <Typography.Paragraph>
          {t("alertEvents.missingReview")}
        </Typography.Paragraph>
      </Modal>
      {current?.page && (
        <>
          <Table<AlertEvent>
            rowKey="sequence"
            columns={columns}
            dataSource={current.page.items}
            loading={current.loading}
            pagination={false}
            scroll={{ x: 900 }}
            locale={{
              emptyText: <Empty description={t("alertEvents.empty")} />,
            }}
          />
          {(current.path.length > 1 || current.page.next_cursor) && (
            <Space wrap>
              <Button
                disabled={readBlocked || current.path.length <= 1}
                onClick={() => void read({ path: current.path.slice(0, -1) })}
              >
                {t("users.previous")}
              </Button>
              <Button
                disabled={
                  readBlocked ||
                  !!current.error ||
                  current.page.next_cursor === null
                }
                onClick={() => {
                  if (current.page?.next_cursor)
                    void read({
                      path: [...current.path, current.page.next_cursor],
                    });
                }}
              >
                {t("users.next")}
              </Button>
            </Space>
          )}
        </>
      )}
      <Typography.Text type="secondary">
        {t("alertEvents.warning")}
      </Typography.Text>
    </Space>
  );
}
