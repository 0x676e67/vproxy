// @vitest-environment jsdom
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { theme } from "antd";
import { consolePalettes, consoleTagTokens } from "../config/theme";
import ThemeSwitch from "./components/ThemeSwitch";
import {
  ConsoleThemeProvider,
  consoleTheme,
  readConsoleMode,
  THEME_STORAGE_KEY,
} from "./theme";

vi.mock("@umijs/max", () => ({ useAntdConfigSetter: () => () => {} }));
vi.mock("./hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: string) => key }),
}));

it("starts light, accepts only the two preferences and tolerates inaccessible storage", () => {
  expect(readConsoleMode()).toBe("light");
  window.localStorage.setItem(THEME_STORAGE_KEY, "dark");
  expect(readConsoleMode()).toBe("dark");
  window.localStorage.setItem(THEME_STORAGE_KEY, "system");
  expect(readConsoleMode()).toBe("light");
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new DOMException("Blocked", "SecurityError");
  });
  expect(readConsoleMode()).toBe("light");
});

it("changes theme even when preference writes are denied and syncs only local theme changes", async () => {
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new DOMException("Full", "QuotaExceededError");
  });
  render(
    <ConsoleThemeProvider>
      <ThemeSwitch />
    </ConsoleThemeProvider>,
  );
  fireEvent.click(
    screen.getByRole("button", { name: "theme.title: theme.light" }),
  );
  fireEvent.click(
    within(await screen.findByRole("menu", { name: "theme.title" })).getByRole(
      "menuitem",
      { name: "theme.dark" },
    ),
  );
  expect(
    await screen.findByRole("button", { name: "theme.title: theme.dark" }),
  ).toBeTruthy();
  act(() =>
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: THEME_STORAGE_KEY,
        storageArea: window.sessionStorage,
      }),
    ),
  );
  expect(document.documentElement.dataset.consoleTheme).toBe("dark");
  act(() =>
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: "unrelated",
        storageArea: window.localStorage,
      }),
    ),
  );
  expect(document.documentElement.dataset.consoleTheme).toBe("dark");
  act(() =>
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: null,
        storageArea: window.localStorage,
      }),
    ),
  );
  expect(document.documentElement.dataset.consoleTheme).toBe("light");
});

function luminance(hex: string) {
  const rgb = hex
    .replace("#", "")
    .match(/../g)!
    .map((pair) => {
      const value = Number.parseInt(pair, 16) / 255;
      return value <= 0.04045
        ? value / 12.92
        : ((value + 0.055) / 1.055) ** 2.4;
    });
  return rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
}
function contrast(a: string, b: string) {
  const values = [luminance(a), luminance(b)].sort((x, y) => x - y);
  return (values[1] + 0.05) / (values[0] + 0.05);
}

it.each(["light", "dark"] as const)(
  "keeps %s text, selection, action states and controls legible",
  (mode) => {
    const palette = consolePalettes[mode],
      tokens = theme.getDesignToken(consoleTheme(mode));
    for (const background of [
      palette.canvas,
      palette.surface,
      palette.elevated,
    ]) {
      for (const text of [
        tokens.colorText,
        tokens.colorTextSecondary,
        tokens.colorTextDescription,
        tokens.colorTextTertiary,
        tokens.colorTextLabel,
        tokens.colorTextPlaceholder,
        tokens.colorLink,
        tokens.colorLinkHover,
        tokens.colorLinkActive,
      ]) {
        expect(
          contrast(text, background),
          `${mode}: ${text} on ${background}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
      expect(contrast(tokens.colorBorder, background)).toBeGreaterThanOrEqual(
        3,
      );
    }
    for (const background of [
      tokens.colorPrimary,
      tokens.colorPrimaryHover,
      tokens.colorPrimaryActive,
    ]) {
      expect(
        contrast(palette.onAccent, background),
        `${mode} action: ${background}`,
      ).toBeGreaterThanOrEqual(4.5);
    }
    expect(contrast(palette.accent, palette.selected)).toBeGreaterThanOrEqual(
      4.5,
    );
    expect(
      contrast(palette.onSelection, palette.selection),
    ).toBeGreaterThanOrEqual(4.5);
    for (const background of [
      palette.sidebar,
      palette.sidebarHover,
      palette.sidebarSelected,
    ]) {
      expect(contrast(palette.sidebarText, background)).toBeGreaterThanOrEqual(
        4.5,
      );
    }
    expect(
      contrast(palette.sidebarAccent, palette.sidebarSelected),
    ).toBeGreaterThanOrEqual(4.5);
    const dropdown = consoleTheme(mode).components?.Dropdown;
    expect(dropdown?.colorPrimary).toBe(palette.accent);
    for (const background of [
      dropdown?.controlItemBgActive,
      dropdown?.controlItemBgActiveHover,
    ]) {
      expect(
        contrast(String(dropdown?.colorPrimary), String(background)),
        `${mode} selected dropdown: ${background}`,
      ).toBeGreaterThanOrEqual(4.5);
    }
    const select = consoleTheme(mode).components?.Select;
    for (const background of [
      select?.optionSelectedBg,
      select?.controlItemBgActiveHover,
    ]) {
      expect(
        contrast(String(select?.optionSelectedColor), String(background)),
        `${mode} selected option: ${background}`,
      ).toBeGreaterThanOrEqual(4.5);
    }
    const tag = consoleTagTokens[mode];
    for (const [foreground, background] of [
      [tokens.blue7, tokens.blue1],
      [tag.green7, tokens.green1],
      [tag.gold7, tokens.gold1],
      [tag.orange7, tokens.orange1],
      [tag.colorSuccess, tokens.colorSuccessBg],
      [tag.colorWarning, tokens.colorWarningBg],
      [tag.colorError, tokens.colorErrorBg],
      [tag.colorInfo, tokens.colorInfoBg],
    ]) {
      expect(
        contrast(foreground, background),
        `${mode} status: ${foreground} on ${background}`,
      ).toBeGreaterThanOrEqual(4.5);
    }
    expect(consoleTheme(mode).components?.Tag).toMatchObject(tag);
    expect(consoleTheme(mode).components?.Form).toMatchObject({
      colorError: tag.colorError,
      colorWarning: tag.colorWarning,
    });
    for (const text of [tag.colorError, tag.colorWarning]) {
      for (const background of [
        palette.canvas,
        palette.surface,
        palette.elevated,
      ]) {
        expect(
          contrast(text, background),
          `${mode} validation: ${text} on ${background}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
  },
);
