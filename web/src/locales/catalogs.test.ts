import { describe, expect, it } from "vitest";
import createRoutes from "../../config/routes";
import enUS from "./en-US";
import zhCN from "./zh-CN";

const argumentsIn = (value: string) =>
  [
    ...new Set([...value.matchAll(/\{(\w+)\s*[,}]/g)].map((match) => match[1])),
  ].sort();

describe("bilingual interface contract", () => {
  it("covers the same messages and interpolation inputs in both languages", () => {
    expect(Object.keys(enUS).sort()).toEqual(Object.keys(zhCN).sort());
    for (const [key, message] of Object.entries(zhCN)) {
      expect(argumentsIn(enUS[key as keyof typeof enUS]), key).toEqual(
        argumentsIn(message),
      );
    }
  });

  it("translates the configured menu and direct Umi labels outside the typed message hook", () => {
    const keys = [
      "app.language",
      "notFound.title",
      "notFound.description",
      "notFound.back",
    ];
    for (const route of createRoutes(false))
      if ("name" in route) keys.push(`menu.${route.name}`);
    for (const key of keys)
      expect(zhCN, key).toHaveProperty([key], expect.any(String));
  });
});
