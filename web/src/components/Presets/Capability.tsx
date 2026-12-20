import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Space,
  Tag,
  Typography,
} from "antd";
import { useCallback, useState } from "react";
import { errorMessage } from "../../api/messages";
import type { PresetCapability } from "../../api/presets";
import { useMessages } from "../../hooks/useMessages";
import { useSessionRead } from "../../hooks/useSessionRead";

const backendTitle = {
  ready: "presets.backend.ready",
  not_configured: "presets.backend.disabled",
  feature_disabled: "presets.backend.disabled",
  platform_unsupported: "presets.backend.unsupported",
  proxy_unavailable: "presets.backend.unavailable",
} as const;

export function CapabilityView({ value }: { value: PresetCapability }) {
  const { t, intl } = useMessages();
  const { backend } = value;
  const ready = backend.state === "ready";
  return (
    <Space orientation="vertical" className="full-width">
      <Alert
        type={ready ? "info" : "warning"}
        showIcon
        title={t(backendTitle[backend.state])}
        description={t("presets.scopeHint")}
      />
      {!ready && (
        <Typography.Text>
          {t(`presets.reason.${backend.state}`)}
        </Typography.Text>
      )}
      <Descriptions
        column={1}
        size="small"
        items={[
          {
            key: "revision",
            label: t("presets.catalogRevision"),
            children: value.preset_revision,
          },
          {
            key: "abi",
            label: t("presets.abi"),
            children: ready ? backend.abi_version : "—",
          },
          {
            key: "at",
            label: t("presets.observed"),
            children:
              value.observed_at_unix_ms === null
                ? "—"
                : new Date(value.observed_at_unix_ms).toLocaleString(
                    intl.locale,
                  ),
          },
          {
            key: "names",
            label: t("presets.available"),
            children: ready ? (
              <Space wrap>
                {backend.available_presets.map((name) => (
                  <Tag key={name}>{name}</Tag>
                ))}
              </Space>
            ) : (
              "—"
            ),
          },
        ]}
      />
    </Space>
  );
}

/** Explicit per-node read, never a poll spawned for every node card. */
export default function CapabilityButton({
  peer,
  disabled,
}: {
  peer: string | null;
  disabled: boolean;
}) {
  const { t } = useMessages();
  const [open, setOpen] = useState(false);
  const view = useSessionRead(
    useCallback((client, signal) => client.presets(peer, signal), [peer]),
    { enabled: open },
  );
  const canClose = peer === null || !view.loading;
  return (
    <>
      <Button size="small" disabled={disabled} onClick={() => setOpen(true)}>
        {t("presets.capability")}
      </Button>
      {open && (
        <Drawer
          open
          title={t("presets.capability")}
          closable={canClose}
          maskClosable={canClose}
          onClose={() => canClose && setOpen(false)}
          destroyOnHidden
        >
          <Space orientation="vertical" className="full-width" size={16}>
            <Typography.Text type="secondary">
              {t("presets.snapshot")}
            </Typography.Text>
            <Button
              loading={view.loading}
              disabled={view.loading || view.blocked}
              onClick={view.refresh}
            >
              {t("users.refresh")}
            </Button>
            {view.error && (
              <Alert
                type="error"
                showIcon
                title={t(errorMessage(view.error))}
              />
            )}
            {view.value && <CapabilityView value={view.value} />}
          </Space>
        </Drawer>
      )}
    </>
  );
}
