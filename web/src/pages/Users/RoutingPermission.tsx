import {
  ProForm,
  ProFormCheckbox,
  ProFormSelect,
} from "@ant-design/pro-components";
import { Alert, Button, Drawer, Modal, Space, Typography } from "antd";
import { useCallback, useState } from "react";
import { readPolicyView, type Saved } from "../../api/scope";
import type { ProxyUser } from "../../api/proxy";
import { schemas, validField } from "../../api/contract";
import type { RoutePermission } from "../../api/routing";
import { fieldRule } from "../../components/fieldRule";
import { usePolicyEditor } from "../../hooks/usePolicyEditor";
import { useMessages } from "../../hooks/useMessages";

export default function RoutingPermission({
  user,
  peer,
  writeBlocked,
  close,
  saved,
}: {
  user: ProxyUser;
  peer: string | null;
  writeBlocked: boolean;
  close: () => void;
  saved: (result: Saved) => void;
}) {
  const { t } = useMessages();
  const [confirmation, setConfirmation] = useState<RoutePermission | null>(
    null,
  );
  const { view, loading, saving, denied, disabled, errors, save, refresh } =
    usePolicyEditor(
      useCallback(
        (client, signal) =>
          readPolicyView(client, peer, signal, () =>
            client.routePermission(peer, user.id, signal),
          ),
        [peer, user.id],
      ),
      writeBlocked,
    );
  return (
    <Drawer
      open
      size="large"
      title={t("resources.permissionTitle", { name: user.name })}
      onClose={() => !saving && !confirmation && close()}
      closable={!saving}
      mask={{ closable: !saving }}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} className="full-width">
        <Alert
          type="info"
          showIcon
          title={t(
            peer === null ? "resources.localOnly" : "resources.remoteScope",
          )}
          description={t("resources.permissionHint")}
        />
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
        {errors.map((error) => (
          <Alert
            key={error}
            type="error"
            showIcon
            title={t(error)}
            description={
              !view && error !== "change.unknown"
                ? t("resources.permissionUnknown")
                : undefined
            }
          />
        ))}
        <Button
          loading={loading}
          disabled={loading || !!confirmation}
          onClick={refresh}
        >
          {t("users.refresh")}
        </Button>
        {view && (
          <ProForm<Omit<RoutePermission, "user_id">>
            key={view.data.revision}
            disabled={disabled}
            initialValues={view.data.item}
            submitter={{
              searchConfig: {
                submitText: t("users.save"),
                resetText: t("users.cancel"),
              },
              submitButtonProps: { loading: saving, disabled },
              resetButtonProps: { disabled: saving, onClick: close },
            }}
            onFinish={async (values) => {
              if (!disabled && !confirmation)
                setConfirmation({ ...values, user_id: user.id });
              return false;
            }}
          >
            <Typography.Paragraph>
              {t("resources.globalRevision")}: {view.data.revision}
            </Typography.Paragraph>
            <ProFormCheckbox name="legacy_allowed">
              {t("resources.legacyAllowed")}
            </ProFormCheckbox>
            <Typography.Paragraph type="secondary">
              {t("resources.legacyHint")}
            </Typography.Paragraph>
            <Alert type="info" showIcon title={t("resources.grantsHint")} />
            {(["exits", "pools"] as const).map((field) => (
              <ProFormSelect
                key={field}
                name={field}
                label={t(
                  field === "exits"
                    ? "resources.exitsGrant"
                    : "resources.poolsGrant",
                )}
                fieldProps={{
                  mode: "tags",
                  maxTagCount: "responsive",
                  tokenSeparators: [",", " ", "\n"],
                }}
                options={view.data.item[field].map((value) => ({
                  value,
                  label: value,
                }))}
                rules={[
                  fieldRule(
                    (value) =>
                      validField(
                        schemas.RoutePermission.properties[field],
                        value,
                      ),
                    t("resources.grantRule"),
                  ),
                ]}
              />
            ))}
            <Typography.Paragraph type="secondary">
              {t("resources.selectorHint")}
            </Typography.Paragraph>
          </ProForm>
        )}
      </Space>
      {confirmation && (
        <Modal
          open
          title={t("resources.permission")}
          onCancel={() => !saving && setConfirmation(null)}
          onOk={() =>
            void save(
              { action: "set_route_permission", permission: confirmation },
              (result) => {
                setConfirmation(null);
                if (result) saved(result);
              },
            )
          }
          okText={t("users.confirm")}
          cancelText={t("users.cancel")}
          confirmLoading={saving}
          okButtonProps={{ danger: true, disabled }}
          cancelButtonProps={{ disabled: saving }}
          closable={!saving}
          mask={{ closable: false }}
        >
          <Typography.Paragraph>
            {t(
              !confirmation.legacy_allowed &&
                !confirmation.exits.length &&
                !confirmation.pools.length
                ? "resources.denyAllHint"
                : "resources.permissionHint",
            )}
          </Typography.Paragraph>
        </Modal>
      )}
    </Drawer>
  );
}
