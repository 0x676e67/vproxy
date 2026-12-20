import { LoginForm, ProCard, ProFormText } from "@ant-design/pro-components";
import { Alert, Form, Typography } from "antd";
import { useEffect } from "react";
import { schemas, validField, type Body } from "../../api/contract";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { useMessages } from "../../hooks/useMessages";

type LoginValues = Body<"/auth/login">;
const fields = schemas.LoginInput.properties;

export default function Login() {
  const { controller, state } = useManagement();
  const { intl, t } = useMessages();
  const [form] = Form.useForm<LoginValues>();
  useEffect(() => {
    const invalid = form
      .getFieldsError()
      .filter(({ errors }) => errors.length > 0);
    if (invalid.length > 0) {
      void form.validateFields(invalid.map(({ name }) => name)).catch(() => {});
    }
  }, [form, intl.locale]);

  return (
    <ProCard variant="outlined" className="management-login">
      <LoginForm<LoginValues>
        form={form}
        contentStyle={{ width: "100%" }}
        title="vproxy"
        subTitle={t("auth.description")}
        submitter={{
          searchConfig: { submitText: t("auth.signIn") },
          submitButtonProps: { loading: state.busy },
        }}
        onFinish={async (values) => {
          const accepted = await controller.login(
            values.username,
            values.password,
          );
          if (accepted) form.resetFields(["password"]);
          return accepted;
        }}
      >
        {state.passwordChangeNotice && (
          <Alert
            className="management-form-notice"
            showIcon
            type={
              state.passwordChangeNotice === "changed" ? "success" : "warning"
            }
            title={t(`account.password.${state.passwordChangeNotice}`)}
          />
        )}
        {state.error && (
          <Alert
            className="management-form-notice"
            type="error"
            showIcon
            title={t(errorMessage(state.error))}
          />
        )}
        <ProFormText
          name="username"
          label={t("auth.username")}
          fieldProps={{
            autoComplete: "username",
            maxLength: fields.username.maxLength,
            disabled: state.busy,
            allowClear: false,
          }}
          rules={[{ required: true, message: t("auth.usernameRequired") }]}
        />
        <ProFormText.Password
          name="password"
          label={t("auth.password")}
          fieldProps={{
            autoComplete: "current-password",
            maxLength: fields.password.maxLength,
            disabled: state.busy,
            allowClear: false,
          }}
          rules={[
            { required: true, message: t("auth.passwordRequired") },
            {
              validator: async (_, value: string | undefined) => {
                if (value && !validField(fields.password, value))
                  throw new Error(
                    t("auth.passwordLength", {
                      bytes: fields.password["x-vproxy-utf8-max-bytes"],
                    }),
                  );
              },
            },
          ]}
        />
        <Typography.Paragraph type="secondary">
          {t("auth.credentialsNotice")}
        </Typography.Paragraph>
      </LoginForm>
    </ProCard>
  );
}
