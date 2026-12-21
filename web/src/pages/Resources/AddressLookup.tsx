import { ProCard } from "@ant-design/pro-components";
import {
  Alert,
  Button,
  Descriptions,
  Input,
  Space,
  Tag,
  Typography,
} from "antd";
import { useCallback, useEffect, useId, useState } from "react";
import { errorMessage } from "../../api/messages";
import { canonicalId } from "../../api/proxy";
import type { Address } from "../../api/routing";
import type { Target } from "../../api/targets";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";

export function AddressFinder({
  address,
  blocked,
  onFind,
}: {
  address: string | null;
  blocked: boolean;
  onFind: (id: string) => void;
}) {
  const { t } = useMessages();
  const inputId = useId();
  const [draft, setDraft] = useState(address ?? "");
  const [invalid, setInvalid] = useState(false);
  useEffect(() => {
    setDraft(address ?? "");
    setInvalid(false);
  }, [address]);
  return (
    <form
      aria-label={t("resources.lookupTitle")}
      style={{ marginBottom: address ? 0 : 16 }}
      onSubmit={(event) => {
        event.preventDefault();
        if (blocked) return;
        if (!canonicalId(draft)) {
          setInvalid(true);
          return;
        }
        setInvalid(false);
        onFind(draft);
      }}
    >
      <Space orientation="vertical" size={8} className="full-width">
        <label htmlFor={inputId}>{t("resources.lookupId")}</label>
        <div className="management-filter-bar management-address-search">
          <Input
            autoFocus={address === null}
            id={inputId}
            value={draft}
            maxLength={128}
            autoComplete="off"
            spellCheck={false}
            disabled={blocked}
            aria-invalid={invalid}
            aria-describedby={invalid ? `${inputId}-error` : undefined}
            className="managed-identifier"
            onChange={(event) => {
              setDraft(event.target.value);
              setInvalid(false);
            }}
          />
          <Button htmlType="submit" disabled={blocked}>
            {t("resources.lookupSubmit")}
          </Button>
        </div>
        {invalid && (
          <Typography.Text id={`${inputId}-error`} type="danger" role="alert">
            {t("resources.idRule")}
          </Typography.Text>
        )}
      </Space>
    </form>
  );
}

/** One exact directory read. Its result never enters the mutation context. */
export default function AddressLookup({
  peer,
  id,
  onTarget,
  onLoading,
  browse,
  onHealth,
}: {
  peer: string | null;
  id: string;
  onTarget: (target: Target | null) => void;
  onLoading: (loading: boolean) => void;
  browse: () => void;
  onHealth: (address: Address) => void;
}) {
  const { t } = useMessages();
  const [stage, setStage] = useState<"target" | "address">("address");
  const {
    value: result,
    error,
    loading,
    cancelled,
    blocked,
    cancel,
    refresh,
  } = useSessionRead(
    useCallback(
      async (client, signal) => {
        if (peer !== null) {
          setStage("target");
          const target = await client.target(peer, signal);
          signal.throwIfAborted();
          onTarget(target);
          setStage("address");
        }
        return client.routingAddress(peer, id, signal);
      },
      [peer, id, onTarget],
    ),
  );
  useEffect(() => {
    onLoading(loading);
    return () => onLoading(false);
  }, [onLoading, loading]);
  const item = result?.item;
  return (
    <ProCard title={t("resources.addresses")} variant="outlined">
      <Space orientation="vertical" size={16} className="full-width">
        <Typography.Text code copyable className="managed-identifier">
          {id}
        </Typography.Text>
        <Alert
          type="info"
          showIcon
          title={t("resources.lookupReadOnly")}
          description={t("resources.healthHint")}
        />
        {loading && (
          <Typography.Text role="status">
            {t("resources.lookupReading")}
          </Typography.Text>
        )}
        {cancelled && (
          <Alert type="info" showIcon title={t("resources.lookupCancelled")} />
        )}
        {error && (
          <Alert
            type="warning"
            showIcon
            title={t(
              stage === "target"
                ? "resources.lookupTargetFailed"
                : error.code === "node_protocol_unsupported"
                  ? "resources.upgradeTarget"
                  : error.status === 404 && error.code === "resource_not_found"
                    ? "resources.lookupNotFound"
                    : "resources.lookupFailed",
            )}
            description={
              stage === "target" ? t(errorMessage(error)) : undefined
            }
          />
        )}
        {result && item && (
          <Descriptions
            column={{ xs: 1, sm: 2 }}
            styles={{ content: { overflowWrap: "anywhere" } }}
            items={[
              {
                key: "node",
                label: t("control.scope"),
                children: peer ?? t("control.localScope"),
              },
              { key: "name", label: t("resources.name"), children: item.name },
              {
                key: "ip",
                label: t("resources.ip"),
                children: (
                  <Typography.Text code copyable>
                    {item.ip}
                  </Typography.Text>
                ),
              },
              {
                key: "prefix",
                label: t("resources.prefixId"),
                children: item.prefix_id ?? "—",
              },
              {
                key: "state",
                label: t("resources.selection"),
                children: <Tag>{t(`resources.${item.state}`)}</Tag>,
              },
              {
                key: "revision",
                label: t("resources.revision"),
                children: item.revision,
              },
              {
                key: "catalog",
                label: t("resources.globalRevision"),
                children: result.revision,
              },
            ]}
          />
        )}
        <Space wrap>
          <Button
            onClick={refresh}
            loading={loading}
            disabled={blocked || loading}
          >
            {t("users.refresh")}
          </Button>
          {loading && (
            <Button disabled={blocked} onClick={cancel}>
              {t("users.cancel")}
            </Button>
          )}
          {item && (
            <Button disabled={blocked} onClick={() => onHealth(item)}>
              {t("resources.health")}
            </Button>
          )}
          <Button onClick={browse} disabled={blocked}>
            {t("resources.lookupBrowse")}
          </Button>
        </Space>
      </Space>
    </ProCard>
  );
}
