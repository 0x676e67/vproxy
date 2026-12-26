import { readFileSync } from "node:fs";
import { dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import * as ts from "typescript";
import { describe, expect, it } from "vitest";
import createRoutes from "../config/routes";

const root = dirname(fileURLToPath(import.meta.url));
describe("fixed internal navigation boundary", () => {
  it("does not feed remote patterns or redirects into the route parser", () => {
    const routes = createRoutes(false);
    expect(routes.map((route) => route.path)).toEqual([
      "/",
      "/nodes",
      "/users",
      "/service",
      "/traffic",
      "/alerts",
      "/logs",
      "/resources",
      "*",
    ]);
    // The sample build does not create an authenticated session.
    const demo = createRoutes(true);
    expect(demo.map((route) => route.path)).toEqual(
      routes.map((route) => route.path),
    );
    const preview = demo.filter(
      (route) => "name" in route && route.component !== "./DemoUnavailable",
    );
    expect(preview.map((route) => route.path)).toEqual(["/nodes"]);
    for (const route of routes) {
      expect(route).not.toHaveProperty("routes");
      if ("redirect" in route) expect(route.redirect).toBe("/nodes");
      if ("component" in route)
        expect(route.component).toMatch(/^\.\/[A-Za-z]+$/);
    }
  });

  it("keeps all source navigation literal or behind reviewed canonical-ID helpers", () => {
    const production = ts.sys.readDirectory(
      root,
      [".ts", ".tsx"],
      ["**/.*", "**/*.test.ts", "**/*.test.tsx"],
      ["**/*"],
    );
    expect(production.length).toBeGreaterThan(0);
    for (const path of production) {
      const source = ts.createSourceFile(
        path,
        readFileSync(path, "utf8"),
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TSX,
      );
      const label = relative(root, path).replaceAll("\\", "/");
      const scopeAdapter = label === "routing/ScopeNavigation.tsx";
      const helpers = new Set<string>();
      for (const statement of source.statements) {
        if (
          !ts.isImportDeclaration(statement) ||
          !ts.isStringLiteral(statement.moduleSpecifier)
        )
          continue;
        const bindings = statement.importClause?.namedBindings;
        if (bindings && ts.isNamedImports(bindings))
          for (const binding of bindings.elements) {
            const name = binding.propertyName?.text ?? binding.name.text;
            expect(name, label).not.toBe("redirect");
            if (name === "useNavigate") {
              expect(scopeAdapter, label).toBe(true);
              expect(statement.moduleSpecifier.text, label).toBe("@umijs/max");
            }
            if (
              statement.moduleSpecifier.text === "../../routing/scope" &&
              name === binding.name.text &&
              [
                "trafficHref",
                "resourcesHref",
                "alertHistoryHref",
                "scopeHref",
              ].includes(name)
            )
              helpers.add(name);
          }
      }
      const visit = (node: ts.Node) => {
        if (ts.isCallExpression(node)) {
          const callee = node.expression.getText(source);
          if (/^(?:navigate|useNavigate)$/.test(callee)) {
            expect(scopeAdapter, label).toBe(true);
            if (callee === "navigate")
              expect(
                node.arguments.map((argument) => argument.getText(source)),
                label,
              ).toEqual(["checked"]);
          }
          expect(callee, label).not.toMatch(
            /^(?:(?:window|globalThis)\.)?open$/,
          );
          expect(callee, label).not.toMatch(
            /(?:^|\.)(?:history\.(?:push|replace)|location\.(?:assign|replace))$/,
          );
        }
        if (
          ts.isBinaryExpression(node) &&
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        )
          expect(node.left.getText(source), label).not.toMatch(
            /^(?:(?:window|globalThis|document)\.)?location(?:\.href)?$/,
          );
        if (
          ts.isJsxAttribute(node) &&
          ["to", "href"].includes(node.name.getText(source))
        ) {
          const value = node.initializer;
          if (value && ts.isStringLiteral(value)) {
            if (value.text === "https://github.com/0x676e67/vproxy") {
              expect(label).toBe("components/ProjectLink/index.tsx");
              return;
            }
            expect(["/nodes", "/users", "/service"], label).toContain(
              value.text,
            );
          } else {
            const expression =
              value && ts.isJsxExpression(value) ? value.expression : undefined;
            if (scopeAdapter) {
              expect(expression?.getText(source), label).toBe("href");
              return;
            }
            if (
              !expression ||
              !ts.isCallExpression(expression) ||
              !ts.isIdentifier(expression.expression)
            )
              throw new Error(`Unchecked navigation in ${label}`);
            expect(helpers.has(expression.expression.text), label).toBe(true);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
  });
});
