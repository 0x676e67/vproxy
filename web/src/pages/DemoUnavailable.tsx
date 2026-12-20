import { Link, useLocation } from "@umijs/max";
import { Result } from "antd";
import ScopeError from "../components/ScopeError";
import { useMessages } from "../hooks/useMessages";
import { isScopedPath, scopeLocation } from "../routing/scope";

export default function DemoUnavailable() {
  const { t } = useMessages();
  const location = useLocation();
  try {
    if (isScopedPath(location.pathname)) scopeLocation(location);
  } catch {
    return <ScopeError />;
  }
  return (
    <Result
      status="info"
      title={t("app.demoTitle")}
      extra={<Link to="/nodes">{t("app.demoNodes")}</Link>}
    />
  );
}
