import {
  ModalForm,
  ProFormSelect,
  ProFormText,
} from "@ant-design/pro-components";
import { Alert } from "antd";
import { enums, schemas, type Schema } from "../../api/contract";
import { canonicalId, validName } from "../../api/proxy";
import {
  validCidr,
  validIp,
  type ResourceKind,
  type RoutingMutation,
} from "../../api/routing";
import { fieldRule } from "../../components/fieldRule";
import { useMessages } from "../../hooks/useMessages";

interface ResourceFields {
  name: string;
  cidr: string;
  ip: string;
  prefix_id: string;
  family: Schema<"AddressFamily">;
}
export default function ResourceForm({
  kind,
  busy,
  close,
  submit,
}: {
  kind: ResourceKind;
  busy: boolean;
  close: () => void;
  submit: (
    change: Extract<RoutingMutation, { name: string }>,
  ) => Promise<boolean>;
}) {
  const { t } = useMessages();
  return (
    <ModalForm<ResourceFields>
      open
      disabled={busy}
      title={t("resources.register")}
      initialValues={{
        name: "",
        cidr: "",
        ip: "",
        prefix_id: "",
        family: "v4",
      }}
      modalProps={{
        destroyOnHidden: true,
        onCancel: () => !busy && close(),
        mask: { closable: false },
        closable: !busy,
      }}
      submitter={{
        searchConfig: {
          submitText: t("users.save"),
          resetText: t("users.cancel"),
        },
        submitButtonProps: { loading: busy, disabled: busy },
        resetButtonProps: { disabled: busy },
      }}
      onFinish={({ name, cidr, ip, prefix_id, family }) => {
        switch (kind) {
          case "prefixes":
            return submit({ action: "create_prefix", name, cidr });
          case "addresses":
            return submit({
              action: "create_address",
              name,
              ip,
              prefix_id: prefix_id || null,
            });
          case "pools":
            return submit({ action: "create_pool", name, family });
        }
      }}
    >
      <Alert
        type="info"
        showIcon
        title={t(
          kind === "prefixes"
            ? "resources.prefixHint"
            : kind === "addresses"
              ? "resources.addressHint"
              : "resources.poolHint",
        )}
      />
      <ProFormText
        name="name"
        label={t("resources.name")}
        fieldProps={{ maxLength: schemas.Name.maxLength, autoComplete: "off" }}
        rules={[
          { required: true, ...fieldRule(validName, t("users.nameRule")) },
        ]}
      />
      {kind === "prefixes" && (
        <ProFormText
          name="cidr"
          label={t("resources.cidr")}
          fieldProps={{
            maxLength: schemas.RoutingCidr.maxLength,
            autoComplete: "off",
          }}
          rules={[
            {
              required: true,
              ...fieldRule(validCidr, t("resources.cidrRule")),
            },
          ]}
        />
      )}
      {kind === "addresses" && (
        <>
          <ProFormText
            name="ip"
            label={t("resources.ip")}
            fieldProps={{ maxLength: 45, autoComplete: "off" }}
            rules={[
              { required: true, ...fieldRule(validIp, t("resources.ipRule")) },
            ]}
          />
          <ProFormText
            name="prefix_id"
            label={t("resources.prefixId")}
            fieldProps={{
              maxLength: schemas.Id.maxLength,
              autoComplete: "off",
            }}
            rules={[
              fieldRule(
                (value) => !value || canonicalId(value),
                t("resources.idRule"),
              ),
            ]}
          />
        </>
      )}
      {kind === "pools" && (
        <ProFormSelect
          name="family"
          label={t("resources.family")}
          options={enums.AddressFamily.map((value) => ({
            value,
            label: `IP${value}`,
          }))}
          rules={[{ required: true }]}
        />
      )}
    </ModalForm>
  );
}
