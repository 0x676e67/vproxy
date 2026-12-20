import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import * as ts from "typescript";
import { describe, expect, it } from "vitest";
import createRoutes from "../config/routes";

const root = dirname(fileURLToPath(import.meta.url));
function sources(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name.startsWith(".")) return [];
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return sources(path);
    return /\.tsx?$/.test(path) && !/\.test\.tsx?$/.test(path) ? [path] : [];
  });
}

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
    const production = sources(root);
    const paths = production.map((path) =>
      relative(root, path).replaceAll("\\", "/"),
    );
    expect(paths).toContain("pages/Alerts/index.tsx");
    expect(paths).not.toContain("pages/Alerts/index.dom.test.tsx");
    for (const path of production) {
      const source = ts.createSourceFile(
        path,
        readFileSync(path, "utf8"),
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TSX,
      );
      const label = relative(root, path);
      const scopeAdapter =
        label.replaceAll("\\", "/") === "routing/ScopeNavigation.tsx";
      const imports = new Map<string, { name: string; module: string }>();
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
            imports.set(binding.name.text, {
              name,
              module: statement.moduleSpecifier.text,
            });
          }
      }
      const visit = (node: ts.Node) => {
        // This is a deliberate source allowlist, not a claim that an old router
        // dependency has no vulnerabilities. New navigation APIs need review.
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
              expect(label.replaceAll("\\", "/")).toBe(
                "components/ProjectLink/index.tsx",
              );
              // ProjectLink renders and verifies the external link in its DOM test.
              return;
            }
            expect(["/nodes", "/users", "/service"], label).toContain(
              value.text,
            );
          } else {
            expect(value && ts.isJsxExpression(value), label).toBe(true);
            const expression =
              value && ts.isJsxExpression(value) ? value.expression : undefined;
            if (scopeAdapter) {
              expect(expression?.getText(source), label).toBe("href");
              return;
            }
            expect(expression && ts.isCallExpression(expression), label).toBe(
              true,
            );
            const name =
              expression &&
              ts.isCallExpression(expression) &&
              ts.isIdentifier(expression.expression)
                ? expression.expression.text
                : "";
            const imported = imports.get(name);
            expect(
              ["trafficHref", "resourcesHref", "alertHistoryHref", "scopeHref"],
              label,
            ).toContain(name);
            expect(imported?.name, label).toBe(name);
            expect(imported?.module, label).toBe("../../routing/scope");
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
  });
});
