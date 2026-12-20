import {
  Alert,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Form,
  Input,
  Modal,
  Space,
  Switch,
  Tag,
  Typography,
} from "antd";
import { useEffect, useRef, useState } from "react";
import { ApiError, apiError, type ManagementClient } from "../../api/client";
import { schemas } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import {
  webhookChange,
  type WebhookChange,
  type WebhookView,
} from "../../api/notifications";
import { drainNonce } from "../../api/runtime";
import { useManagement } from "../../auth/context";
import {
  browserJournal,
  type JournalEntry,
  type JournalLease,
} from "../../auth/review-journal";
import {
  webhookCodec,
  webhookResult,
  type WebhookNote,
} from "../../auth/webhook-review";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";

interface Fields {
  enabled: boolean;
  automatic_retry: boolean;
  url: string;
  bearer: string;
  clear_bearer: boolean;
  discard_pending: boolean;
}
const fields = (view: WebhookView): Fields => ({
  enabled: view.enabled,
  automatic_retry: view.automatic_retry,
  url: "",
  bearer: "",
  clear_bearer: false,
  discard_pending: false,
});

async function readWebhook(client: ManagementClient, signal: AbortSignal) {
  const node = await client.node(signal);
  return client.webhook(node.node_id, signal);
}

/** Local settings are deliberately outside target control. Browser notes retain
 * assertions for unknown writes, never destination capabilities or tokens. */
export default function WebhookSettings() {
  const { t } = useMessages(),
    { controller, state } = useManagement();
  const [form] = Form.useForm<Fields>();
  const discard = Form.useWatch("discard_pending", form);
  const [journal] = useState(() =>
    browserJournal("notifications", webhookCodec),
  );
  const [notes, setNotes] = useState<readonly JournalEntry<WebhookNote>[]>([]);
  const read = useSessionRead(readWebhook);
  const latest = read.value;
  const [value, setValue] = useState<WebhookView | null>(null);
  const [writeError, setWriteError] = useState<ApiError | null>(null);
  const [writing, setWriting] = useState(false);
  const [fresh, setFresh] = useState(false);
  const [issue, setIssue] = useState(false);
  const [confirm, setConfirm] = useState<
    "save" | "forget" | "retry" | JournalEntry<WebhookNote> | null
  >(null);
  const pending = useRef<AbortController | null>(null);
  const mounted = useRef(false);
  const epoch = controller.generation();
  const busy = writing || read.loading;
  const failure = writeError ?? read.error;
  const action =
    typeof confirm === "string" ? confirm : confirm ? "review" : "save";
  const reloadNotes = () => {
    setNotes(journal.load());
    setIssue(journal.issue() !== null);
  };
  const session = state.session;
  const review =
    value && session
      ? notes.find(
          (row) =>
            row.value.nodeId === value.node_id &&
            row.value.administratorId === session.administrator.id,
        )
      : undefined;
  const disabled = busy || state.busy || !session || !value || !fresh || issue;

  const refresh = () => {
    if (read.isPending() || pending.current) return;
    setFresh(false);
    setWriteError(null);
    void read.refresh();
  };
  useEffect(() => {
    const detach = journal.subscribe(reloadNotes);
    reloadNotes();
    return detach;
  }, [journal]);
  useEffect(() => {
    mounted.current = true;
    setValue(null);
    setFresh(false);
    setConfirm(null);
    setWriteError(null);
    setWriting(false);
    form.resetFields();
    return () => {
      mounted.current = false;
      pending.current?.abort();
      pending.current = null;
    };
  }, [session, epoch, form]);
  useEffect(() => {
    if (!latest) return;
    // A delivery update at the same revision must preserve unsaved fields.
    if (value?.node_id !== latest.node_id || value.revision !== latest.revision)
      form.setFieldsValue(fields(latest));
    setValue(latest);
    setFresh(true);
    reloadNotes();
  }, [latest]);

  const submit = async () => {
    if (
      !confirm ||
      !value ||
      !session ||
      disabled ||
      read.isPending() ||
      pending.current
    )
      return;
    const current = () =>
      mounted.current &&
      controller.generation() === epoch &&
      controller.snapshot().session === session;
    if (typeof confirm === "object") {
      if (
        confirm.id === review?.id &&
        (await journal.clear(confirm.key, confirm.id, current)) &&
        current()
      ) {
        setConfirm(null);
        reloadNotes();
      }
      return;
    }
    if (review) return;
    const request = new AbortController();
    pending.current = request;
    const belongs = () => current() && !request.signal.aborted;
    let lease: JournalLease | null = null,
      admitted = false;
    setWriting(true);
    setWriteError(null);
    try {
      const input = form.getFieldsValue(),
        operation = drainNonce();
      const forget = action === "forget";
      const delivery = action === "retry" ? value.pending : null;
      const payload: WebhookChange | null =
        action === "retry"
          ? null
          : webhookChange({
              expected_node_id: value.node_id,
              expected_revision: value.revision,
              operation_id: operation,
              enabled: !forget && !!input.enabled,
              automatic_retry: !forget && !!input.automatic_retry,
              url: forget || !input.url ? null : input.url,
              bearer: forget || !input.bearer ? null : input.bearer,
              clear_bearer: !forget && !!input.clear_bearer,
              clear_destination: forget,
              discard_pending: !!input.discard_pending,
            });
      const note: WebhookNote = {
        administratorId: session.administrator.id,
        nodeId: value.node_id,
        operationId: operation,
        revision: value.revision,
        action: action === "retry" ? "retry" : "configure",
        deliveryId: delivery?.id ?? null,
        attempts: delivery?.attempts ?? null,
      };
      if (payload?.enabled && !payload.url && !value.configured)
        throw new ApiError("format");
      lease = await journal.acquire(note, belongs);
      if (!lease || !belongs()) {
        if (belongs()) setIssue(true);
        return;
      }
      const next = await controller.resource(
        session,
        async (client, csrf, signal) => {
          admitted = true;
          // Inputs are never retained to replay a lost write. Only the non-secret
          // note survives reload; a fresh read resolves the original operation.
          form.setFieldsValue({ url: "", bearer: "" });
          return payload
            ? client.configureWebhook(payload, csrf, signal)
            : client.retryWebhook(
                {
                  expected_node_id: value.node_id,
                  expected_revision: value.revision,
                  delivery_id: delivery?.id ?? "",
                  expected_attempts: delivery?.attempts ?? 0,
                },
                csrf,
                signal,
              );
        },
        request.signal,
      );
      if (!belongs()) return;
      if (!lease.remove()) setIssue(true);
      setValue(next);
      setFresh(true);
      form.setFieldsValue(fields(next));
    } catch (error) {
      const problem = apiError(error);
      if (belongs()) {
        if (!admitted) {
          // Local preflight made no request and cannot stale the saved view.
          // Keep the fields editable so a mistyped URL needs no refresh cycle.
          setWriteError(new ApiError("server", "invalid_webhook", 400));
        } else {
          // These fixed rejections occur before the store mutates this request.
          // 5xx/network/invalid success stay unknown and cannot trigger a replay.
          if (
            problem.kind === "server" &&
            [400, 403, 409].includes(problem.status ?? 0)
          )
            lease?.remove();
          setWriteError(problem);
          setFresh(false);
        }
      }
    } finally {
      if (!admitted) lease?.remove();
      lease?.release();
      if (pending.current === request) {
        pending.current = null;
        setWriting(false);
        setConfirm(null);
        reloadNotes();
      }
    }
  };
  const delivery = value?.pending;
  return (
    <Card title={t("notifications.title")}>
      <Space orientation="vertical" size={16} className="full-width">
        <Typography.Paragraph>
          {t("notifications.description")}
        </Typography.Paragraph>
        <Button
          onClick={refresh}
          disabled={busy || state.busy || !session}
          loading={busy}
        >
          {t("notifications.refresh")}
        </Button>
        {failure && (
          <Alert type="error" showIcon title={t(errorMessage(failure))} />
        )}
        {issue && (
          <Alert
            type="warning"
            showIcon
            title={t("notifications.notesUnavailable")}
          />
        )}
        {value && (
          <>
            <Descriptions
              size="small"
              column={1}
              items={[
                {
                  key: "enabled",
                  label: t("notifications.savedState"),
                  children: (
                    <Tag>
                      {t(
                        value.enabled
                          ? "notifications.enabled"
                          : "notifications.disabled",
                      )}
                    </Tag>
                  ),
                },
                {
                  key: "destination",
                  label: t("notifications.destination"),
                  children: t(
                    value.configured
                      ? "notifications.configured"
                      : "notifications.notConfigured",
                  ),
                },
                {
                  key: "token",
                  label: t("notifications.token"),
                  children: t(
                    value.has_bearer
                      ? "notifications.configured"
                      : "notifications.notConfigured",
                  ),
                },
                {
                  key: "cursor",
                  label: t("notifications.cursor"),
                  children: value.cursor,
                },
                {
                  key: "skipped",
                  label: t("notifications.skipped"),
                  children: value.skipped_through,
                },
                {
                  key: "accepted",
                  label: t("notifications.lastAccepted"),
                  children:
                    value.last_accepted_delivery_id ?? t("notifications.none"),
                },
                {
                  key: "discarded",
                  label: t("notifications.discarded"),
                  children:
                    value.discarded_delivery_id ?? t("notifications.none"),
                },
              ]}
            />
            {delivery && (
              <Alert
                showIcon
                type={
                  delivery.outcome === "ready" || delivery.outcome === "sending"
                    ? "info"
                    : "warning"
                }
                title={t(`notifications.outcome.${delivery.outcome}`)}
                description={
                  <Space orientation="vertical" size={4}>
                    <Typography.Text code>{delivery.id}</Typography.Text>
                    <Typography.Text>
                      {t("notifications.attempts", {
                        count: delivery.attempts,
                      })}
                      {delivery.http_status
                        ? ` · HTTP ${delivery.http_status}`
                        : ""}
                    </Typography.Text>
                    {delivery.automatic_retry_eligible && (
                      <Typography.Text>
                        {t("notifications.autoEligible")}
                      </Typography.Text>
                    )}
                    <Typography.Text>
                      {t("notifications.refreshDelivery")}
                    </Typography.Text>
                  </Space>
                }
              />
            )}
            {review && (
              <Alert
                type="warning"
                showIcon
                title={t("notifications.reviewRequired")}
                description={
                  <Space orientation="vertical">
                    <Typography.Text>
                      {t(
                        `notifications.result.${webhookResult(review.value, value)}`,
                      )}
                    </Typography.Text>
                    <Typography.Text code>
                      {review.value.operationId}
                    </Typography.Text>
                    <Button
                      onClick={() => setConfirm(review)}
                      disabled={disabled}
                    >
                      {t("notifications.finishReview")}
                    </Button>
                  </Space>
                }
              />
            )}
            <Form
              form={form}
              layout="vertical"
              disabled={disabled || !!review}
              onFinish={() => setConfirm("save")}
            >
              <Form.Item
                name="enabled"
                label={t("notifications.enable")}
                valuePropName="checked"
              >
                <Switch />
              </Form.Item>
              <Form.Item
                name="url"
                label={t("notifications.url")}
                extra={t("notifications.urlHint")}
              >
                <Input.Password
                  autoComplete="off"
                  maxLength={schemas.WebhookChange.properties.url.maxLength}
                  placeholder={
                    value.configured ? t("notifications.keep") : "https://"
                  }
                />
              </Form.Item>
              <Form.Item
                name="bearer"
                label={t("notifications.token")}
                extra={t("notifications.tokenHint")}
              >
                <Input.Password
                  autoComplete="new-password"
                  maxLength={schemas.WebhookChange.properties.bearer.maxLength}
                  placeholder={value.has_bearer ? t("notifications.keep") : ""}
                />
              </Form.Item>
              <Form.Item name="clear_bearer" valuePropName="checked">
                <Checkbox>{t("notifications.clearToken")}</Checkbox>
              </Form.Item>
              <Form.Item
                name="automatic_retry"
                valuePropName="checked"
                extra={t("notifications.autoHint")}
              >
                <Checkbox>{t("notifications.auto")}</Checkbox>
              </Form.Item>
              {delivery && (
                <Form.Item name="discard_pending" valuePropName="checked">
                  <Checkbox>{t("notifications.discardHint")}</Checkbox>
                </Form.Item>
              )}
              <Space wrap>
                <Button
                  type="primary"
                  htmlType="submit"
                  disabled={disabled || !!review || (!!delivery && !discard)}
                >
                  {t("notifications.save")}
                </Button>
                <Button
                  danger
                  onClick={() => setConfirm("forget")}
                  disabled={
                    disabled ||
                    !!review ||
                    !value.configured ||
                    (!!delivery && !discard)
                  }
                >
                  {t("notifications.forget")}
                </Button>
                {delivery &&
                  [
                    "unknown",
                    "rejected",
                    "deferred",
                    "destination_blocked",
                  ].includes(delivery.outcome) && (
                    <Button
                      onClick={() => setConfirm("retry")}
                      disabled={
                        disabled ||
                        !!review ||
                        delivery.attempts >
                          schemas.WebhookRetry.properties.expected_attempts
                            .maximum
                      }
                    >
                      {t("notifications.retry")}
                    </Button>
                  )}
              </Space>
            </Form>
          </>
        )}
        <Modal
          open={confirm !== null}
          title={t(
            action === "review"
              ? "notifications.finishReview"
              : `notifications.${action}`,
          )}
          okText={t("notifications.confirm")}
          cancelText={t("notifications.cancel")}
          onCancel={() => setConfirm(null)}
          onOk={() => void submit()}
          confirmLoading={busy}
          okButtonProps={{
            disabled: disabled || (action !== "review" && !!review),
          }}
        >
          <Typography.Paragraph>
            {t(`notifications.${action}Warning`)}
          </Typography.Paragraph>
        </Modal>
      </Space>
    </Card>
  );
}
