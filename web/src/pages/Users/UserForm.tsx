import {
  ModalForm,
  ProFormCheckbox,
  ProFormDigit,
  ProFormText,
} from "@ant-design/pro-components";
import { enums, schemas } from "../../api/contract";
import {
  validName,
  type ProxyUser,
  type UserChange,
  type UserInput,
} from "../../api/proxy";
import { fieldRule } from "../../components/fieldRule";
import { useMessages } from "../../hooks/useMessages";
import { Alert, Tooltip } from "antd";

const concurrentLimit = schemas.User.properties.concurrent_limit;

export default function UserForm({
  user,
  busy,
  close,
  submit,
  changed,
}: {
  user: ProxyUser | null;
  busy: boolean;
  close: () => void;
  submit: (change: Extract<UserChange, { name: string }>) => Promise<boolean>;
  changed: boolean;
}) {
  const { t } = useMessages();
  return (
    <ModalForm<UserInput>
      open
      disabled={busy}
      title={t(user ? "users.edit" : "users.create")}
      initialValues={
        user ?? {
          name: "",
          protocols: [...enums.Protocol],
          concurrent_limit: 32,
        }
      }
      modalProps={{
        destroyOnHidden: true,
        onCancel: close,
        mask: { closable: false },
        closable: !busy,
      }}
      submitter={{
        searchConfig: {
          submitText: t("users.save"),
          resetText: t("users.cancel"),
        },
        submitButtonProps: { loading: busy, disabled: changed },
        resetButtonProps: { disabled: busy },
      }}
      onFinish={async (input) => {
        if (changed) return false;
        return submit(
          user
            ? { action: "update_user", id: user.id, ...input }
            : { action: "create_user", ...input },
        );
      }}
    >
      {changed && (
        <Alert
          type="warning"
          showIcon
          title={t("users.reviewChanged")}
          description={t("users.reviewChangedHint")}
        />
      )}
      <ProFormText
        name="name"
        label={t("users.name")}
        fieldProps={{ maxLength: schemas.Name.maxLength, autoComplete: "off" }}
        rules={[
          { required: true, ...fieldRule(validName, t("users.nameRule")) },
        ]}
      />
      <ProFormCheckbox.Group
        name="protocols"
        label={t("users.protocols")}
        options={enums.Protocol.map((value) => ({
          value,
          label:
            value === "http" ? (
              <Tooltip title={t("users.httpShared")}>
                <span>HTTP + HTTPS</span>
              </Tooltip>
            ) : (
              value.toUpperCase()
            ),
        }))}
      />
      <ProFormDigit
        name="concurrent_limit"
        label={t("users.limit")}
        min={concurrentLimit.minimum}
        max={concurrentLimit.maximum}
        fieldProps={{ precision: 0 }}
        rules={[{ required: true, message: t("users.limitRule") }]}
      />
    </ModalForm>
  );
}
