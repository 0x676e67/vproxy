import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import * as router from "react-router";
import * as dom from "react-router-dom";
import * as umi from "@umijs/renderer-react";
import { describe, expect, it } from "vitest";
import configureRouter from "../../config/router";
import { StaticRouter } from "react-router-dom/server";

const require = createRequire(import.meta.url);

describe("Umi Router 7 compatibility", () => {
  it("resolves Umi, DOM and the server adapter to one Router context", () => {
    expect(dom.Router).toBe(router.Router);
    expect(dom.useLocation).toBe(router.useLocation);
    expect(umi.useLocation).toBe(router.useLocation);
    for (const owner of [
      "@umijs/preset-umi",
      "@umijs/renderer-react",
      "@umijs/server",
    ]) {
      const fromOwner = createRequire(require.resolve(owner + "/package.json"));
      for (const name of ["react-router", "react-router-dom"])
        expect(fromOwner.resolve(name + "/package.json")).toBe(
          require.resolve(name + "/package.json"),
        );
    }
    expect(StaticRouter).toBe(router.StaticRouter);
  });

  it("places the exact server adapter before package aliases and retains generated TS paths", () => {
    const callbacks: Record<
      string,
      (value: Record<string, unknown>) => Record<string, unknown>
    > = {};
    configureRouter({
      cwd: process.cwd(),
      modifyConfig(
        callback: (value: Record<string, unknown>) => Record<string, unknown>,
      ) {
        callbacks.config = callback;
      },
      modifyDefaultConfig(
        callback: (value: Record<string, unknown>) => Record<string, unknown>,
      ) {
        callbacks.defaults = callback;
      },
      modifyTSConfig(
        callback: (value: Record<string, unknown>) => Record<string, unknown>,
      ) {
        callbacks.ts = callback;
      },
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
    expect(aliases).toMatchObject({
      umi: "@@/exports",
      "@": "/src",
      "@@": "/tmp",
    });
    expect(aliases["react-router-dom/server$"]).toBe(
      path.join(process.cwd(), "src/routing/server.ts"),
    );
    // Exercise Webpack's resolver, not just the spelling of an alias key. A
    // prefix-first map loses /server to the package directory before our shim.
    const resolver = require("enhanced-resolve").create.sync;
    const options = {
      extensions: [".ts", ".js", ".json"],
      conditionNames: ["module", "import", "default"],
      mainFields: ["browser", "module", "main"],
    };
    const resolve = resolver({ ...options, alias: aliases });
    expect(resolve(process.cwd(), "react-router-dom/server")).toBe(
      aliases["react-router-dom/server$"],
    );
    expect(resolve(process.cwd(), "react-router/dom")).toBe(
      resolver(options)(process.cwd(), "react-router/dom"),
    );
    expect(resolve(process.cwd(), "react-router")).toBe(
      path.join(coreRoot, require("react-router/package.json").module),
    );
    expect(resolve(process.cwd(), "react-router-dom")).toBe(
      path.join(domRoot, require("react-router-dom/package.json").module),
    );
    expect(aliases).not.toHaveProperty("react-router");
    expect(aliases).not.toHaveProperty("react-router-dom");
    expect(() =>
      resolve(process.cwd(), "react-router-dom/serverish"),
    ).toThrow();
    const ts = callbacks.ts({
      compilerOptions: {
        paths: { "@/*": ["src/*"], "@@/*": ["src/.umi/*"] },
        strict: true,
      },
    });
    expect(ts.compilerOptions).toEqual({
      strict: true,
      paths: {
        "@/*": ["src/*"],
        "@@/*": ["src/.umi/*"],
        "react-router-dom/server": [aliases["react-router-dom/server$"]],
      },
    });
  });

  it("keeps the generated history bridge and TS aliases without editing generated output", () => {
    const generated = JSON.parse(
      readFileSync("src/.umi/tsconfig.json", "utf8"),
    );
    expect(generated.compilerOptions.paths).toHaveProperty("@/*");
    expect(generated.compilerOptions.paths).toHaveProperty("@@/*");
    expect(generated.compilerOptions.paths).toHaveProperty("@umijs/max");
    expect(generated.compilerOptions.paths).not.toHaveProperty("react-router$");
    expect(generated.compilerOptions.paths).not.toHaveProperty(
      "react-router-dom$",
    );
    expect(generated.compilerOptions.paths["react-router-dom/server"]).toEqual([
      path.join(process.cwd(), "src/routing/server.ts"),
    ]);
  });
});
