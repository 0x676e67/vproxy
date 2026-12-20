import { Alert, Button, Result, Space, Spin } from "antd";
import { lazy, Suspense, type ReactNode } from "react";
import { errorMessage } from "../../api/messages";
import { useManagement } from "../../auth/context";
import { useMessages } from "../../hooks/useMessages";

// Only an anonymous session needs the sign-in form and ProForm.
const Login = lazy(() => import("./Login"));

/** Keep navigation and all live pages unmounted until the session is known. */
export default function ManagementGate({
  actions,
  children,
}: {
  actions?: ReactNode;
  children: ReactNode;
}) {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  if (state.phase === "authenticated") return children;

  const checking = (
    <div className="management-state" role="status">
      <Space orientation="vertical">
        <Spin />
        <span>{t("auth.checking")}</span>
      </Space>
    </div>
  );
  const httpsRequired = state.error?.kind === "https";
  return (
    <div className="management-auth-shell">
      <header className="management-auth-shell-actions">{actions}</header>
      <main className="management-auth-shell-content">
        {state.phase === "checking" ? (
          checking
        ) : state.phase === "anonymous" ? (
          <Suspense fallback={checking}>
            <Login />
          </Suspense>
        ) : (
          <Result
            status="warning"
            title={t(httpsRequired ? "auth.httpsTitle" : "auth.unavailable")}
            subTitle={t(errorMessage(state.error))}
            extra={
              httpsRequired ? undefined : (
                <Button type="primary" onClick={() => void controller.check()}>
                  {t("api.retry")}
                </Button>
              )
            }
          />
        )}
      </main>
    </div>
  );
}

/** Keep the sign-out warning visible inside the page until the session is checked. */
export function ManagementPage({ children }: { children: ReactNode }) {
  const { controller, state } = useManagement();
  const { t } = useMessages();
  return (
    <Space orientation="vertical" size={16} className="full-width">
      {state.error && (
        <Alert
          type="error"
          showIcon
          title={t("auth.logoutUnconfirmed")}
          description={
            state.error.kind === "network"
              ? undefined
              : t(errorMessage(state.error))
          }
          action={
            <Button onClick={() => void controller.check()}>
              {t("auth.refreshSession")}
            </Button>
          }
        />
      )}
      {children}
    </Space>
  );
}
