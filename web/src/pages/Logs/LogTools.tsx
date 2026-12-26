import { Alert, Button, Descriptions, Flex, Modal, Typography } from "antd";
import type { ManagementClient } from "../../api/client";
import { errorMessage } from "../../api/messages";
import { formatBytes } from "../../api/traffic";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";

export function LogTime({ value }: { value: string | null }) {
  const { t } = useMessages();
  if (value === null) return t("logs.noTime");
  const date = new Date(Number(value));
  if (Number.isNaN(date.getTime())) return `${value} ms`;
  const stamp = date.toISOString();
  return <time dateTime={stamp}>{stamp.slice(0, -1).replace("T", " ")}</time>;
}

const readStorage = (client: ManagementClient, signal: AbortSignal) =>
  client.logStorage(signal);

export function LogStorage({
  open,
  close,
}: {
  open: boolean;
  close: () => void;
}) {
  const { t, intl } = useMessages();
  const { value, error, loading, blocked, refresh } = useSessionRead(
    readStorage,
    { enabled: open },
  );
  const bytes = value && formatBytes(value.used_bytes, intl.locale);

  return (
    <Modal
      open={open}
      title={t("logs.storage")}
      onCancel={close}
      footer={
        <Flex justify="end" wrap gap={8}>
          <Button
            loading={loading}
            disabled={blocked}
            onClick={() => void refresh()}
          >
            {t("logs.refresh")}
          </Button>
          <Button type="primary" onClick={close}>
            {t("logs.close")}
          </Button>
        </Flex>
      }
    >
      <Flex vertical gap={16}>
        {loading && <span role="status">{t("logs.loading")}</span>}
        {error && (
          <Alert showIcon type="error" title={t(errorMessage(error))} />
        )}
        {value && bytes && (
          <Descriptions column={1} layout="vertical" size="small">
            <Descriptions.Item label={t("logs.used")}>
              {value.used_bytes === null ? (
                t("logs.sharedStorage")
              ) : (
                <span>
                  {bytes.compact}
                  {bytes.exact !== bytes.compact && ` (${bytes.exact})`}
                </span>
              )}
            </Descriptions.Item>
            <Descriptions.Item label={t("logs.oldest")}>
              <LogTime value={value.oldest_at_unix_ms} />
            </Descriptions.Item>
            <Descriptions.Item label={t("logs.newest")}>
              <LogTime value={value.newest_at_unix_ms} />
            </Descriptions.Item>
          </Descriptions>
        )}
        <Typography.Text type="secondary">
          {t("logs.retention")}
        </Typography.Text>
      </Flex>
    </Modal>
  );
}

// Let the browser consume the local download before releasing the blob.
export function downloadLog(log: string, contents: string) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(
    new Blob([contents], { type: "application/json;charset=utf-8" }),
  );
  try {
    link.href = url;
    link.download = `vproxy-${log}-${Date.now()}.json`;
    link.click();
  } finally {
    window.setTimeout(URL.revokeObjectURL, 1000, url);
  }
}
