import { Collapse } from "antd";
import { useState, type ReactNode } from "react";

/** Keep operation controllers mounted while hidden; a pending review stays open. */
export default function NodeOperations({
  identity,
  label,
  forceRender,
  pending,
  children,
}: {
  identity: string;
  label: string;
  forceRender?: boolean;
  pending: boolean;
  children: ReactNode;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  return (
    <Collapse
      ghost
      activeKey={pending || expanded === identity ? ["operations"] : []}
      onChange={(keys) => setExpanded(keys.length ? identity : null)}
      items={[
        {
          key: "operations",
          label,
          forceRender,
          children,
        },
      ]}
    />
  );
}
