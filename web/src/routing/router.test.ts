import { createRequire } from "node:module";
import path from "node:path";
import { expect, it } from "vitest";
import configureRouter from "../../config/router";

const require = createRequire(import.meta.url);

it("resolves the removed Router server entry without breaking the real DOM export", () => {
  const callbacks: Record<
    string,
    (value: Record<string, unknown>) => Record<string, unknown>
  > = {};
  configureRouter({
    cwd: process.cwd(),
    modifyConfig(callback: typeof callbacks.config) {
      callbacks.config = callback;
    },
    modifyDefaultConfig(callback: typeof callbacks.defaults) {
      callbacks.defaults = callback;
    },
    modifyTSConfig() {},
  } as unknown as Parameters<typeof configureRouter>[0]);
  const domRoot = path.dirname(
    require.resolve("react-router-dom/package.json"),
  );
  const coreRoot = path.dirname(require.resolve("react-router/package.json"));
  const defaults = callbacks.defaults({
    alias: {
      "react-router": coreRoot,
      "react-router-dom": domRoot,
      umi: "@@/exports",
    },
  });
  const configured = require("@umijs/utils").lodash.merge(
    defaults,
    callbacks.config({ alias: { "@": "/src", "@@": "/tmp" } }),
  );
  const aliases = configured.alias as Record<string, string>;
  // Exercise Webpack's resolver, not just the spelling of an alias key. A
  // prefix-first map loses /server to the package directory before our shim.
  const resolver = require("enhanced-resolve").create.sync;
  const options = {
    extensions: [".ts", ".js", ".json"],
    conditionNames: ["module", "import", "default"],
    mainFields: ["browser", "module", "main"],
  };
  const resolve = resolver({ ...options, alias: aliases });
  expect(resolve(process.cwd(), "react-router")).toBe(
    path.join(coreRoot, require("react-router/package.json").module),
  );
  expect(resolve(process.cwd(), "react-router-dom")).toBe(
    path.join(domRoot, require("react-router-dom/package.json").module),
  );
  expect(() => resolve(process.cwd(), "react-router-dom/serverish")).toThrow();
  expect(resolve(process.cwd(), "react-router-dom/server")).toBe(
    path.join(process.cwd(), "src/routing/server.ts"),
  );
  expect(resolve(process.cwd(), "react-router/dom")).toBe(
    resolver(options)(process.cwd(), "react-router/dom"),
  );
});
