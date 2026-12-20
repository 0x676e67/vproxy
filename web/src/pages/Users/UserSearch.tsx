import { Button, Form, Input, Select, Space } from "antd";
import { useEffect } from "react";
import {
  trimSearch,
  userSearchQuery,
  type UserSearchInput,
} from "../../api/proxy";
import { useMessages } from "../../hooks/useMessages";

export function UserSearchFields({
  crossNode = false,
}: {
  crossNode?: boolean;
}) {
  const { t } = useMessages();
  const form = Form.useFormInstance<UserSearchInput>();
  return (
    <>
      <Form.Item
        name="mode"
        label={t("users.searchMode")}
        className={crossNode ? undefined : "management-search-mode"}
      >
        <Select
          style={crossNode ? { width: 140 } : undefined}
          onChange={() => void form.validateFields(["q"]).catch(() => {})}
          options={[
            { value: "name", label: t("users.searchName") },
            { value: "id", label: t("users.searchId") },
          ]}
        />
      </Form.Item>
      <Form.Item
        name="q"
        label={t("users.searchQuery")}
        dependencies={["mode"]}
        className={crossNode ? undefined : "management-search-query"}
        style={crossNode ? { flex: "1 1 240px", minWidth: 0 } : undefined}
        rules={[
          {
            validator: async (_, value: unknown) => {
              try {
                userSearchQuery({
                  mode: form.getFieldValue("mode"),
                  q: typeof value === "string" ? trimSearch(value) : "",
                });
              } catch {
                throw new Error(t("users.searchInvalid"));
              }
            },
          },
        ]}
      >
        <Input autoComplete="off" />
      </Form.Item>
    </>
  );
}

export default function UserSearch({
  disabled,
  submit,
  clear,
  value,
}: {
  disabled: boolean;
  submit: (value: UserSearchInput) => void;
  clear: () => void;
  value: UserSearchInput | null;
}) {
  const { t } = useMessages();
  const [form] = Form.useForm<UserSearchInput>();
  useEffect(() => {
    // A new selection replaces the draft even when it locates the same ID.
    form.setFieldsValue(value ?? { mode: "name", q: "" });
  }, [form, value]);
  return (
    <Form<UserSearchInput>
      name="managed-users-search"
      form={form}
      layout="vertical"
      initialValues={{ mode: "name", q: "" }}
      disabled={disabled}
      aria-label={t("users.searchTitle")}
      className="management-user-search"
      onFinish={(value) => {
        if (!disabled) submit({ mode: value.mode, q: trimSearch(value.q) });
      }}
    >
      <div className="management-filter-bar">
        <UserSearchFields />
        <Form.Item className="management-search-actions">
          <Space wrap>
            <Button htmlType="submit" type="primary">
              {t("users.searchSubmit")}
            </Button>
            <Button
              disabled={disabled || !value}
              onClick={() => {
                if (disabled) return;
                form.resetFields();
                clear();
              }}
            >
              {t("users.searchClear")}
            </Button>
          </Space>
        </Form.Item>
      </div>
    </Form>
  );
}
