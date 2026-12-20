import { createRequire } from "node:module";
import messages from "../locales/en-US";

export { Link, useLocation, useNavigate } from "react-router-dom";

// Resolve the same react-intl instance as Umi's locale plugin, even when nested.
const require = createRequire(import.meta.url);
const { createIntl } = createRequire(
  require.resolve("@umijs/plugins/package.json"),
)("react-intl");
const intl = createIntl({ locale: "en-US", messages });
export const useIntl: typeof import("@umijs/max").useIntl = () => intl;
