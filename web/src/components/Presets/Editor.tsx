import { ProForm, ProFormSelect } from "@ant-design/pro-components";
import { Alert, Button, Drawer, Form, Modal, Space, Typography } from "antd";
import { useCallback, useState } from "react";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import {
  presetNames,
  allowsDefault,
  type Preset,
  readPresetView,
  type PresetChange,
} from "../../api/presets";
import type { Saved } from "../../api/scope";
import { useMessages } from "../../hooks/useMessages";
import { CapabilityView } from "./Capability";

type Fields = { default_preset: Preset | "none"; allowed_presets: Preset[] };
export default function PresetEditor({
  entity,
  peer,
  writeBlocked,
  close,
  saved,
}: {
  entity: { kind: "user" | "pool"; id: string; name: string };
  peer: string | null;
  writeBlocked: boolean;
  close: () => void;
  saved: (value: Saved) => void;
}) {
  const { t } = useMessages();
  const [form] = Form.useForm<Fields>();
  const [confirmation, setConfirmation] = useState<PresetChange | null>(null);
  const { view, loading, saving, denied, disabled, errors, save, refresh } =
    usePolicyEditor(
      useCallback(
        (client, signal) =>
          readPresetView(client, peer, signal, async () =>
            entity.kind === "user"
              ? client.userPresets(peer, entity.id, signal)
              : client.poolPreset(peer, entity.id, signal),
          ),
        [peer, entity.id, entity.kind],
      ),
      writeBlocked,
    );

  const busy = saving || (peer !== null && loading);

  const current = view?.data.item;
  return (
    <Drawer
      open
      size="large"
      title={t("presets.editorTitle", { name: entity.name })}
      closable={!busy}
      mask={{ closable: !busy }}
      onClose={() => !busy && !confirmation && close()}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} className="full-width">
        <Alert
          type="info"
          showIcon
          title={t("presets.newFlows")}
          description={t("presets.precedence")}
        />
        {errors.map((error) => (
          <Alert key={error} type="error" showIcon title={t(error)} />
        ))}
        <Button
          loading={loading}
          disabled={loading || !!confirmation}
          onClick={refresh}
        >
          {t("users.refresh")}
        </Button>
        {view && current && (
          <>
            <CapabilityView value={view.capability} />
            {denied && (
              <Alert
                type="warning"
                showIcon
                title={t(
                  peer === null
                    ? "control.locallyManaged"
                    : "resources.remoteWriteHint",
                )}
              />
            )}
            <Typography.Text>
              {t("resources.globalRevision")}: {view.data.revision}
            </Typography.Text>
            <ProForm<Fields>
              form={form}
              disabled={disabled}
              preserve={false}
              initialValues={{
                default_preset: current.default_preset ?? "none",
                allowed_presets:
                  "allowed_presets" in current ? current.allowed_presets : [],
              }}
              submitter={{
                searchConfig: {
                  submitText: t("users.save"),
                  resetText: t("users.cancel"),
                },
                submitButtonProps: { disabled, loading: busy },
                resetButtonProps: { disabled: busy, onClick: close },
              }}
              onFinish={async (fields) => {
                if (disabled || confirmation) return false;
                const default_preset =
                  fields.default_preset === "none"
                    ? null
                    : fields.default_preset;
                if (entity.kind === "pool") {
                  setConfirmation({
                    kind: "pool_preset",
                    data: { pool_id: entity.id, default_preset },
                  });
                } else {
                  const data = {
                    user_id: entity.id,
                    default_preset,
                    allowed_presets: fields.allowed_presets ?? [],
                  };
                  if (allowsDefault(data))
                    setConfirmation({ kind: "user_presets", data });
                  else
                    form.setFields([
                      {
                        name: "default_preset",
                        errors: [t("presets.defaultRule")],
                      },
                    ]);
                }
                return false;
              }}
            >
              {entity.kind === "user" && (
                <ProFormSelect
                  name="allowed_presets"
                  label={t("presets.allowed")}
                  mode="multiple"
                  options={presetNames.map((value) => ({
                    value,
                    label: value,
                  }))}
                  fieldProps={{ allowClear: true }}
                />
              )}
              <ProFormSelect
                name="default_preset"
                label={t("presets.default")}
                options={[
                  {
                    value: "none",
                    label: t(
                      entity.kind === "user"
                        ? "presets.native"
                        : "presets.inherit",
                    ),
                  },
                  ...presetNames.map((value) => ({ value, label: value })),
                ]}
                rules={[{ required: true }]}
              />
            </ProForm>
          </>
        )}
      </Space>
      {confirmation && (
        <Modal
          open
          title={t("presets.confirm")}
          onOk={() =>
            void save(confirmation, (result) => {
              setConfirmation(null);
              if (result) saved(result);
            })
          }
          onCancel={() => !busy && setConfirmation(null)}
          confirmLoading={busy}
          mask={{ closable: false }}
          closable={!busy}
          okButtonProps={{ disabled }}
          cancelButtonProps={{ disabled: busy }}
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
        >
          <Typography.Paragraph>{t("presets.newFlows")}</Typography.Paragraph>
          <Typography.Paragraph>{t("presets.precedence")}</Typography.Paragraph>
        </Modal>
      )}
    </Drawer>
  );
}
