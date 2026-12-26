import { Alert, Button, Descriptions, Flex, Modal, Typography } from "antd";
import { useEffect, useRef, useState } from "react";
import type { Schema } from "../../api/contract";
import { apiError } from "../../api/error";
import { useManagement } from "../../auth/context";
import { useMessages } from "../../hooks/useMessages";

export default function SourceNetwork({
  ip,
  disabled,
}: {
  ip: string;
  disabled: boolean;
}) {
  const { t } = useMessages();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        className="log-ip"
        type="link"
        size="small"
        disabled={disabled}
        onClick={() => setOpen(true)}
      >
        {t("logs.network")}
      </Button>
      {open && <Lookup ip={ip} close={() => setOpen(false)} />}
    </>
  );
}

function Lookup({ ip, close }: { ip: string; close: () => void }) {
  const { t } = useMessages();
  const {
    controller,
    state: { session, busy },
  } = useManagement();
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const [result, setResult] = useState<
    Schema<"SourceNetwork"> | "pending" | "local" | "failed" | null
  >(null);

  async function lookup() {
    if (!session || busy || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setResult("pending");
    try {
      const value = await controller.resource(
        session,
        (client, csrf, signal) => client.sourceNetwork(ip, csrf, signal),
        request.signal,
      );
      setResult(value);
    } catch (error) {
      if (!request.signal.aborted)
        setResult(
          apiError(error).code === "non_public_source" ? "local" : "failed",
        );
    }
  }

  const confirm = !result || result === "pending";
  return (
    <Modal
      open
      title={t("logs.network")}
      okText={t("logs.networkSend")}
      okButtonProps={{ disabled: busy || !session }}
      confirmLoading={result === "pending"}
      onOk={lookup}
      onCancel={close}
      cancelText={t("logs.cancel")}
      footer={
        confirm ? undefined : <Button onClick={close}>{t("logs.close")}</Button>
      }
    >
      <Flex vertical gap={12} style={{ overflowWrap: "anywhere" }}>
        <strong>{ip}</strong>
        {confirm && <span>{t("logs.networkConsent")}</span>}
        {result === "local" && <span>{t("logs.networkLocal")}</span>}
        {result === "failed" && (
          <Alert showIcon type="warning" title={t("logs.networkFailed")} />
        )}
        {result && typeof result === "object" && (
          <>
            {result.prefix ? (
              <Descriptions column={1} layout="vertical" size="small">
                <Descriptions.Item label={t("logs.networkPrefix")}>
                  {result.prefix}
                </Descriptions.Item>
                <Descriptions.Item label={t("logs.networkOrigins")}>
                  <Flex vertical gap={4}>
                    {result.asns.map(({ asn, holder }) => (
                      <div key={asn}>
                        <strong>AS{asn}</strong>{" "}
                        <bdi>{holder || t("logs.networkUnknown")}</bdi>
                      </div>
                    ))}
                  </Flex>
                </Descriptions.Item>
              </Descriptions>
            ) : (
              <span>{t("logs.networkEmpty")}</span>
            )}
            <Typography.Text type="secondary">
              {t("logs.networkNotice")}
            </Typography.Text>
          </>
        )}
      </Flex>
    </Modal>
  );
}
