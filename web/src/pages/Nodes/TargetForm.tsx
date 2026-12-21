import { Alert, Checkbox, Form, Input, Modal, type FormInstance } from "antd";
import type { ReactNode } from "react";
import { schemas } from "../../api/contract";
import { canonicalId } from "../../api/proxy";
import {
  canonicalOrigin,
  validServerIp,
  type Target,
  type TargetInput,
} from "../../api/targets";
import { useMessages } from "../../hooks/useMessages";
import { fieldRule } from "../../components/fieldRule";

export function TargetFields({
  target,
  form,
  disabled,
  submit,
}: {
  target?: Target;
  form: FormInstance<TargetInput>;
  disabled: boolean;
  submit: (value: TargetInput) => Promise<unknown>;
}) {
  const { t } = useMessages();
  return (
    <Form
      form={form}
      layout="vertical"
      preserve={false}
      disabled={disabled}
      initialValues={{
        node_id: target?.node_id ?? "",
        origin: target?.origin ?? "",
        active: !target || target.state === "active",
        server_ip: target?.server_ip ?? "",
      }}
      onFinish={(value) =>
        void submit({ ...value, server_ip: value.server_ip || null })
      }
    >
      <Form.Item
        name="node_id"
        label={t("control.nodeId")}
        rules={[fieldRule(canonicalId, t("control.idRule"))]}
      >
        <Input
          disabled={!!target}
          maxLength={schemas.Id.maxLength}
          autoComplete="off"
        />
      </Form.Item>
      <Form.Item
        name="origin"
        label={t("control.origin")}
        extra={t("control.originHint")}
        rules={[fieldRule(canonicalOrigin, t("control.originRule"))]}
      >
        <Input
          maxLength={schemas.TargetOrigin.maxLength}
          autoComplete="off"
          placeholder="https://node.example:9443"
        />
      </Form.Item>
      <Form.Item name="active" valuePropName="checked">
        <Checkbox>{t("control.managementEnabled")}</Checkbox>
      </Form.Item>
      <Form.Item
        name="server_ip"
        style={{ marginBottom: 0 }}
        label={t("control.serverIp")}
        extra={t("control.serverIpHint")}
        rules={[
          fieldRule(
            (value) =>
              value === undefined || value === "" || validServerIp(value),
            t("control.serverIpRule"),
          ),
        ]}
      >
        <Input maxLength={45} autoComplete="off" />
      </Form.Item>
    </Form>
  );
}

export default function TargetForm({
  target,
  busy,
  blocked,
  notice,
  close,
  submit,
}: {
  target: Target;
  busy: boolean;
  blocked: boolean;
  notice: ReactNode;
  close: () => void;
  submit: (value: TargetInput) => Promise<boolean>;
}) {
  const { t } = useMessages();
  const [form] = Form.useForm<TargetInput>();
  return (
    <Modal
      open
      title={t("control.editTarget")}
      okText={t("users.save")}
      cancelText={t("users.cancel")}
      confirmLoading={busy}
      okButtonProps={{ disabled: blocked }}
      maskClosable={false}
      closable={!busy}
      cancelButtonProps={{ disabled: busy }}
      onCancel={close}
      onOk={() => form.submit()}
      destroyOnHidden
    >
      <Alert type="info" showIcon title={t("control.enrollmentRequired")} />
      {notice}
      <TargetFields
        target={target}
        form={form}
        disabled={busy || blocked}
        submit={submit}
      />
    </Modal>
  );
}
