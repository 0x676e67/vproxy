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
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, apiError } from "../../api/client";
import { connectionUrl, listenerChoices } from "../../api/endpoints";
import type { EndpointSelection } from "../../api/endpointSettings";
import { changeUnknown } from "../../api/error";
import { policyWritable, readPolicyContext } from "../../api/scope";
import { nextRevision } from "../../api/proxy";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { useMessages, type MessageKey } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";
import EndpointEditor from "./EndpointEditor";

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
  const { value, loading, error, refresh, isPending, cancel } = useSessionRead(
    useCallback(
      async (client, signal) => {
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
      [peer, nodeId],
    ),
    { enabled: open && !disabled, retain: "loading" },
  );
  const [editing, setEditing] = useState<string | null>(null);
  const [notice, setNotice] = useState<MessageKey | null>(null);
  const [unknown, setUnknown] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [writing, setWriting] = useState(false);
  const [writeError, setWriteError] = useState<ApiError | null>(null);
  const mutation = useRef<AbortController | null>(null);
  const settings = value?.settings;
  const entry = settings?.listeners.find((item) => item.id === editing);
  const detachedEntry = settings?.detached.find((item) => item.id === editing);
  const failure = writeError ?? error;
  const refreshSession = failure?.code === "invalid_csrf";
  const busy = loading || writing;
  const ready = !busy && !failure && !disabled && !state.busy;
  const authorized = policyWritable(value?.context ?? null);
  const editable = ready && authorized && !unknown;
  const canCopy = ready && !unknown;
  const canBeginNew = ready && authorized && unknown && reviewed;

  const cancelWrite = useCallback(() => {
    // Closing the modal cannot undo a dispatched write.
    if (mutation.current) {
      setUnknown(true);
      mutation.current.abort();
    }
  }, []);
  useEffect(() => {
    setEditing(null);
    setNotice(null);
    setWriteError(null);
    setReviewed(false);
    return cancelWrite;
  }, [refresh, cancelWrite]);
  useEffect(() => {
    // A local modal guard is not a cross-session/node operation journal.
    setUnknown(false);
    setWriting(false);
    mutation.current = null;
    if (!state.session) setOpen(false);
  }, [peer, nodeId, epoch, state.session]);

  const close = () => {
    cancel();
    cancelWrite();
    setOpen(false);
  };
  const readLatest = async () => {
    if (isPending() || mutation.current) return;
    setEditing(null);
    setWriteError(null);
    setReviewed(false);
    // Only an explicit read begun after the write settled permits a new intent.
    if (await refresh()) setReviewed(true);
  };
  const save = async (selection: EndpointSelection) => {
    if (
      !state.session ||
      !value ||
      !editing ||
      !editable ||
      isPending() ||
      mutation.current
    )
      return;
    const work = new AbortController();
    const current = () =>
      !work.signal.aborted && controller.generation() === epoch;
    setNotice(null);
    try {
      await controller.resource(
        state.session,
        (client, csrf, signal) => {
          if (!entry && !(detachedEntry && selection.mode === "inherit"))
            throw new ApiError("format");
          // Counter exhaustion is a local failure before dispatch.
          nextRevision(value.settings.revision);
          mutation.current = work;
          setWriting(true);
          return client.setEndpointSelection(
            value.context,
            value.settings,
            editing,
            selection,
            csrf,
            signal,
          );
        },
        work.signal,
      );
    } catch (error) {
      if (current()) {
        if (mutation.current === work && changeUnknown(error)) {
          setUnknown(true);
          setReviewed(false);
        } else setWriteError(apiError(error));
      }
      return;
    } finally {
      if (mutation.current === work) {
        mutation.current = null;
        setWriting(false);
      }
    }
    if (current()) {
      setEditing(null);
      setNotice("connections.declarationSaved");
      await refresh();
    }
  };
  const feedback = (
    <>
      {failure && (
        <Alert type="error" showIcon title={t(errorMessage(failure))} />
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
                disabled={busy || disabled || state.busy}
                onClick={() =>
                  void (refreshSession ? controller.check() : readLatest())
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
                      isPending() ||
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
            {loading && !settings && (
              <div role="status">
                <Spin /> {t("connections.reading")}
              </div>
            )}
            {settings && entry ? (
              <EndpointEditor
                key={
                  settings.revision + ":" + settings.generation + ":" + entry.id
                }
                entry={entry}
                busy={busy}
                blocked={!!failure || unknown || !authorized}
                notice={feedback}
                cancel={() => setEditing(null)}
                submit={save}
              />
            ) : detachedEntry ? (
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
                    disabled={!editable}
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
                              onClick={() => setEditing(listener.id)}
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
                                        onClick={() => setEditing(item.id)}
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
