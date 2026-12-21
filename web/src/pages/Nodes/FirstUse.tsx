import { useState } from "react";
import { Link } from "@umijs/max";
import { Collapse, Typography } from "antd";
import { policyState } from "../../api/messages";
import type { PolicyStatus } from "../../api/proxy";
import { useMessages } from "../../hooks/useMessages";

/** Guidance uses the card's observation, not a separate readiness check. */
export default function FirstUse({
  policy,
  initialSetup = true,
  unavailable,
}: {
  initialSetup?: boolean;
  policy: PolicyStatus | null;
  unavailable: boolean;
}) {
  const { t } = useMessages();
  const [expanded, setExpanded] = useState<boolean>();
  const showGuide = expanded ?? (initialSetup && !policy?.proxy_running);
  const runtime =
    unavailable || !policy ? "setup.firstUse.unread" : policyState(policy);
  return (
    <section aria-label={t("setup.firstUse.title")}>
      <Collapse
        size="small"
        activeKey={showGuide ? ["first-use"] : []}
        onChange={(keys) => setExpanded(keys.length > 0)}
        items={[
          {
            key: "first-use",
            label: t("setup.firstUse.title"),
            children: (
              <ol className="management-first-use" role="list">
                <li>
                  <Typography.Text strong>
                    {t("setup.firstUse.users")}
                  </Typography.Text>
                  <Typography.Paragraph type="secondary">
                    {t(
                      unavailable || !policy
                        ? "setup.firstUse.ownerUnknown"
                        : policy.controller_node_id === null
                          ? "setup.firstUse.userHint"
                          : "setup.firstUse.delegated",
                    )}
                  </Typography.Paragraph>
                  <Link to="/users">{t("setup.firstUse.manageUsers")}</Link>
                </li>
                <li>
                  <Typography.Text strong>
                    {t("setup.firstUse.listener")}
                  </Typography.Text>
                  <Typography.Paragraph>{t(runtime)}</Typography.Paragraph>
                  <Typography.Paragraph type="secondary">
                    {t("setup.firstUse.notTested")}
                  </Typography.Paragraph>
                  <Link to="/service">{t("service.title")}</Link>
                </li>
                <li>
                  <Typography.Text strong>
                    {t("setup.firstUse.endpoints")}
                  </Typography.Text>
                  <Typography.Paragraph type="secondary">
                    {t(
                      unavailable
                        ? "setup.firstUse.endpointUnavailable"
                        : "setup.firstUse.endpointHint",
                    )}
                  </Typography.Paragraph>
                </li>
              </ol>
            ),
          },
        ]}
      />
    </section>
  );
}
