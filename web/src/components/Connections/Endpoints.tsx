import {
  Alert,
  Button,
  Card,
  Collapse,
  Descriptions,
  Empty,
  Modal,
  Space,
  Spin,
  Typography,
} from "antd";
import { useEffect, useRef, useState } from "react";
import { ApiError, apiError } from "../../api/client";
import { connectionUrl, listenerChoices } from "../../api/endpoints";
import type {
  EndpointSelection,
  EndpointSettings,
} from "../../api/endpointSettings";
import { changeUnknown } from "../../api/error";
import {
  policyWritable,
  readPolicyContext,
  type PolicyContext,
} from "../../api/scope";
import { nextRevision } from "../../api/proxy";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import EndpointEditor from "./EndpointEditor";

interface ReadState {
  peer: string | null;
  nodeId: string | undefined;
  epoch: number;
  value: { settings: EndpointSettings; context: PolicyContext } | null;
  error: ApiError | null;
}

/** The selected node's persistent client declarations, not its listener
 * configuration. An uncertain write is only observed, never auto-submitted. */
export default function EndpointButton({
  peer,
  nodeId,
  disabled = false,
}: {
  peer: string | null;
  nodeId?: string;
  disabled?: boolean;
}) {
  const { t } = useMessages();
  const { controller, state } = useManagement();
  const epoch = controller.generation();
  const [open, setOpen] = useState(false);
  const [view, setView] = useState<ReadState | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{
    id: string;
    detached: boolean;
  } | null>(null);
  const [notice, setNotice] = useState<MessageKey | null>(null);
  const [unknown, setUnknown] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [writing, setWriting] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const mutation = useRef<AbortController | null>(null);
  const serial = useRef(0);
  const valid = (work: AbortController, id: number) =>
    !work.signal.aborted &&
    id === serial.current &&
    epoch === controller.generation();
  const current =
    view?.peer === peer && view.nodeId === nodeId && view.epoch === epoch
      ? view
      : null;
  const value = current?.value;
  const settings = value?.settings;
  const blocked = !!current?.error;
  const refreshSession = current?.error?.code === "invalid_csrf";
  const loading = open && current === null;

  const read = async (review = false) => {
    if (!state.session || state.busy || disabled || pending.current) return;
    const work = new AbortController();
    const id = ++serial.current;
    // An observation begun before the old mutation's caller settles cannot
    // authorize a new intent just because its response arrives later. Caller
    // cancellation still says nothing about the server's commit outcome.
    const reviewAfterWrite = review && mutation.current === null;
    pending.current = work;
    setBusy(true);
    setEditing(null);
    setReviewed(false);
    try {
      const result = await controller.resource(
        state.session,
        async (client, _csrf, signal) => {
          const context = await readPolicyContext(client, peer, signal);
          signal.throwIfAborted();
          const settings = await client.endpointSettings(peer, signal);
          if (
            settings.node_id !== context.policy.node_id ||
            (nodeId !== undefined && settings.node_id !== nodeId)
          )
            throw new ApiError("format");
          return { settings, context };
        },
        work.signal,
      );
      if (valid(work, id)) {
        setView({ peer, nodeId, epoch, value: result, error: null });
        setReviewed(reviewAfterWrite && mutation.current === null);
      }
    } catch (error) {
      if (valid(work, id))
        setView({
          peer,
          nodeId,
          epoch,
          value: null,
          error: apiError(error),
        });
    } finally {
      if (pending.current === work) {
        pending.current = null;
        setBusy(false);
      }
    }
  };
  useEffect(() => {
    setView(null);
    setBusy(false);
    setEditing(null);
    setNotice(null);
    setReviewed(false);
    if (open && state.phase === "authenticated" && !state.busy && !disabled)
      void read();
    return () => {
      // Cancellation cannot undo a dispatched mutation. Keep its uncertainty
      // when only the modal closes; a different session/node resets below.
      if (mutation.current && mutation.current === pending.current)
        setUnknown(true);
      serial.current++;
      pending.current?.abort();
      pending.current = null;
    };
    // Each read belongs to one modal/session/target scope, not every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    open,
    peer,
    nodeId,
    epoch,
    state.session,
    state.phase,
    state.busy,
    disabled,
  ]);
  useEffect(() => {
    setUnknown(false);
    setReviewed(false);
    setWriting(false);
    mutation.current = null;
    // A local modal guard is not a cross-session/node operation journal.
  }, [peer, nodeId, epoch, state.session]);
  useEffect(() => {
    if (state.phase !== "authenticated") setOpen(false);
  }, [state.phase]);
  const close = () => {
    if (mutation.current) setUnknown(true);
    setReviewed(false);
    serial.current++;
    pending.current?.abort();
    pending.current = null;
    setOpen(false);
    setView(null);
    setBusy(false);
    setEditing(null);
  };
  const save = async (selection: EndpointSelection) => {
    if (
      !state.session ||
      state.busy ||
      pending.current ||
      mutation.current ||
      !value ||
      !editing ||
      blocked ||
      unknown ||
      !policyWritable(value.context)
    )
      return;
    const work = new AbortController();
    const id = ++serial.current;
    const before = value;
    const listenerId = editing.id;
    const detached = editing.detached;
    pending.current = work;
    setBusy(true);
    setNotice(null);
    let refresh = false;
    try {
      await controller.resource(
        state.session,
        async (client, csrf, signal) => {
          const previous = before.settings;
          const collection = detached ? previous.detached : previous.listeners;
          if (
            !collection.some((entry) => entry.id === listenerId) ||
            (detached && selection.mode !== "inherit")
          )
            throw new ApiError("format");
          // Validate finite counters before dispatch; a local validation error
          // must not be presented as a possibly committed network operation.
          nextRevision(previous.revision);
          signal.throwIfAborted();
          mutation.current = work;
          setWriting(true);
          return client.setEndpointSelection(
            before.context,
            previous,
            listenerId,
            selection,
            csrf,
            signal,
          );
        },
        work.signal,
      );
      if (!valid(work, id)) return;
      setEditing(null);
      setNotice("connections.declarationSaved");
      refresh = true;
    } catch (error) {
      if (valid(work, id)) {
        if (mutation.current === work && changeUnknown(error)) setUnknown(true);
        else
          setView({
            peer,
            nodeId,
            epoch,
            value: before,
            error: apiError(error),
          });
      }
    } finally {
      if (mutation.current === work) {
        mutation.current = null;
        setWriting(false);
      }
      if (pending.current === work) {
        pending.current = null;
        setBusy(false);
      }
    }
    if (refresh) await read();
  };
  const ready =
    !busy && !writing && !blocked && !loading && !disabled && !state.busy;
  const authorized = policyWritable(value?.context ?? null);
  const writable = ready && authorized;
  const editable = writable && !unknown;
  const canCopy = ready && !unknown;
  const canBeginNew = writable && unknown && reviewed;
  const entry =
    editing && settings?.listeners.find((item) => item.id === editing.id);
  const detachedEntry =
    editing && settings?.detached.find((item) => item.id === editing.id);
  const feedback = (
    <>
      {current?.error && (
        <Alert type="error" showIcon title={t(errorMessage(current.error))} />
      )}
      {notice && (
        <Alert
          type={notice === "connections.declarationSaved" ? "success" : "info"}
          showIcon
          title={t(notice)}
        />
      )}
      {unknown && (
        <Alert type="warning" showIcon title={t("connections.writeUnknown")} />
      )}
    </>
  );
  return (
    <>
      <Button
        size="small"
        disabled={disabled || state.busy || state.phase !== "authenticated"}
        onClick={() => setOpen(true)}
      >
        {t("connections.open")}
      </Button>
      {open && state.phase === "authenticated" && (
        <Modal
          open
          title={t("connections.open")}
          width={760}
          onCancel={close}
          destroyOnHidden
          style={{ top: 16, margin: "0 auto", maxWidth: "calc(100% - 32px)" }}
          classNames={{
            container: "connection-modal-container",
            body: "connection-modal-body",
          }}
          footer={<Button onClick={close}>{t("connections.close")}</Button>}
        >
          <Space orientation="vertical" size={16} className="full-width">
            <Space wrap className="connection-form-actions">
              <Button
                loading={busy}
                disabled={busy || loading || disabled || state.busy}
                onClick={() =>
                  void (refreshSession ? controller.check() : read(true))
                }
              >
                {t(
                  refreshSession
                    ? "users.checkSession"
                    : "connections.readLatest",
                )}
              </Button>
              {unknown && (
                <Button
                  disabled={!canBeginNew}
                  onClick={() => {
                    if (
                      !canBeginNew ||
                      pending.current ||
                      mutation.current ||
                      controller.generation() !== epoch
                    )
                      return;
                    // Explicitly begin a new intent from the reviewed snapshot;
                    // neither replay nor claim completion of the previous one.
                    setUnknown(false);
                    setReviewed(false);
                    setEditing(null);
                    setNotice("connections.newDeclarationNotice");
                  }}
                >
                  {t("connections.beginNewDeclaration")}
                </Button>
              )}
            </Space>
            {loading && (
              <div role="status">
                <Spin /> {t("connections.reading")}
              </div>
            )}
            {settings && editing && !editing.detached && entry ? (
              <EndpointEditor
                key={
                  settings.revision + ":" + settings.generation + ":" + entry.id
                }
                entry={entry}
                busy={busy}
                blocked={blocked || unknown || !authorized}
                notice={feedback}
                cancel={() => setEditing(null)}
                submit={save}
              />
            ) : editing?.detached && detachedEntry ? (
              <>
                {feedback}
                <Alert
                  type="warning"
                  showIcon
                  title={t("connections.clearDetachedHint")}
                  description={
                    <Typography.Text code className="managed-identifier">
                      {detachedEntry.protocol.toUpperCase()} —{" "}
                      {detachedEntry.bind}
                    </Typography.Text>
                  }
                />
                <Space wrap className="connection-form-actions">
                  <Button disabled={busy} onClick={() => setEditing(null)}>
                    {t("users.cancel")}
                  </Button>
                  <Button
                    danger
                    loading={busy}
                    disabled={
                      blocked ||
                      unknown ||
                      !policyWritable(value?.context ?? null)
                    }
                    onClick={() => void save({ mode: "inherit" })}
                  >
                    {t("connections.clearDetached")}
                  </Button>
                </Space>
              </>
            ) : (
              <>
                {feedback}
                {settings && (
                  <>
                    <Descriptions
                      column={1}
                      size="small"
                      items={[
                        {
                          key: "node",
                          label: t("control.nodeId"),
                          children: (
                            <Typography.Text
                              code
                              className="managed-identifier"
                            >
                              {settings.node_id}
                            </Typography.Text>
                          ),
                        },
                        {
                          key: "running",
                          label: t("connections.observedState"),
                          children: t(
                            settings.proxy_running
                              ? "connections.running"
                              : "connections.stopped",
                          ),
                        },
                        {
                          key: "revision",
                          label: t("connections.metadataRevision"),
                          children: settings.revision,
                        },
                      ]}
                    />
                    <Alert
                      type="info"
                      showIcon
                      title={t("connections.connectivityNotTested")}
                    />
                    {!authorized && (
                      <Alert
                        type="warning"
                        showIcon
                        title={t("control.denied")}
                      />
                    )}
                    {!settings.listeners.length && (
                      <Empty description={t("connections.noListeners")} />
                    )}
                    {settings.listeners.map((listener, index) => {
                      const choices = listenerChoices(listener, index);
                      return (
                        <Card
                          key={listener.id}
                          size="small"
                          title={listener.protocol.toUpperCase()}
                          extra={
                            <Button
                              size="small"
                              disabled={!editable}
                              onClick={() =>
                                setEditing({
                                  id: listener.id,
                                  detached: false,
                                })
                              }
                            >
                              {t("connections.editAddress")}
                            </Button>
                          }
                        >
                          <Space
                            orientation="vertical"
                            size={12}
                            className="full-width"
                          >
                            <Descriptions
                              column={1}
                              size="small"
                              items={[
                                {
                                  key: "bind",
                                  label: t("connections.bind"),
                                  children: (
                                    <Typography.Text
                                      code
                                      className="managed-identifier"
                                    >
                                      {listener.bind}
                                    </Typography.Text>
                                  ),
                                },
                                {
                                  key: "public",
                                  label: t("connections.publicAddress"),
                                  children:
                                    listener.public_address === null ? (
                                      t("connections.notPublished")
                                    ) : (
                                      <Typography.Text
                                        code
                                        className="managed-identifier"
                                      >
                                        {listener.public_address}
                                      </Typography.Text>
                                    ),
                                },
                                {
                                  key: "selection",
                                  label: t("connections.selectionMode"),
                                  children: t(
                                    `connections.mode.${listener.selection.mode}`,
                                  ),
                                },
                              ]}
                            />
                            {choices.map((choice) => (
                              <Space
                                key={choice.key}
                                orientation="vertical"
                                size={4}
                                className="full-width"
                              >
                                <Typography.Text strong>
                                  {choice.protocol.toUpperCase()}
                                </Typography.Text>
                                <Typography.Text
                                  code
                                  copyable={canCopy}
                                  className="managed-identifier"
                                >
                                  {connectionUrl(choice)}
                                </Typography.Text>
                                {choice.protocol === "masque" && (
                                  <Typography.Text type="secondary">
                                    {t("connections.masqueAuth")}
                                  </Typography.Text>
                                )}
                              </Space>
                            ))}
                          </Space>
                        </Card>
                      );
                    })}
                    {!!settings.detached.length && (
                      <Collapse
                        items={[
                          {
                            key: "detached",
                            label:
                              t("connections.detached") +
                              " (" +
                              settings.detached.length +
                              ")",
                            children: (
                              <Space
                                orientation="vertical"
                                className="full-width"
                              >
                                <Typography.Paragraph>
                                  {t("connections.detachedHint")}
                                </Typography.Paragraph>
                                {settings.detached.map((item) => (
                                  <Card
                                    key={item.id}
                                    size="small"
                                    title={item.protocol.toUpperCase()}
                                  >
                                    <Space
                                      orientation="vertical"
                                      className="full-width"
                                    >
                                      <Typography.Text
                                        code
                                        className="managed-identifier"
                                      >
                                        {item.bind}
                                      </Typography.Text>
                                      <Typography.Text>
                                        {t(
                                          `connections.mode.${item.selection.mode}`,
                                        )}
                                      </Typography.Text>
                                      {item.selection.mode === "custom" && (
                                        <Typography.Text
                                          code
                                          className="managed-identifier"
                                        >
                                          {item.selection.public_address}
                                        </Typography.Text>
                                      )}
                                      <Button
                                        danger
                                        disabled={!editable}
                                        onClick={() =>
                                          setEditing({
                                            id: item.id,
                                            detached: true,
                                          })
                                        }
                                      >
                                        {t("connections.clearDetached")}
                                      </Button>
                                    </Space>
                                  </Card>
                                ))}
                              </Space>
                            ),
                          },
                        ]}
                      />
                    )}
                    <Collapse
                      items={[
                        {
                          key: "details",
                          label: t("connections.endpointDetails"),
                          children: (
                            <Space
                              orientation="vertical"
                              className="full-width"
                            >
                              <Typography.Paragraph>
                                {t("connections.metadataOnlyHint")}
                              </Typography.Paragraph>
                              <Typography.Paragraph>
                                {t("connections.endpointHint")}
                              </Typography.Paragraph>
                              <Typography.Paragraph>
                                {t("connections.runningHint")}
                              </Typography.Paragraph>
                              <Typography.Paragraph>
                                {t("connections.configuredHint")}
                              </Typography.Paragraph>
                              <Typography.Paragraph>
                                {t("connections.unconfiguredHint")}
                              </Typography.Paragraph>
                            </Space>
                          ),
                        },
                      ]}
                    />
                    <Alert
                      type="info"
                      showIcon
                      title={t("connections.withoutCredentials")}
                      description={t("connections.credentialHint")}
                    />
                  </>
                )}
              </>
            )}
          </Space>
        </Modal>
      )}
    </>
  );
}
