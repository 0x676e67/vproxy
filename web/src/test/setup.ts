import { afterEach, beforeEach, vi } from "vitest";
import { createTestLocks } from "./web-locks";

// Most suites intentionally run in Node. Do not add a browser, storage or
// navigator to that environment just to make browser-only code appear usable.
if (typeof window !== "undefined") {
  if (!window.navigator.locks) {
    Object.defineProperty(window.navigator, "locks", {
      configurable: true,
      value: createTestLocks(),
    });
  }
  const { cleanup } = await import("@testing-library/react");
  const computed = window.getComputedStyle.bind(window);

  beforeEach(() => {
    window.localStorage.clear();
    // jsdom lacks layout, media queries and computed styles for pseudo-elements.
    vi.stubGlobal("getComputedStyle", (element: Element) => computed(element));
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
    vi.stubGlobal("matchMedia", (media: string) => ({
      matches: false,
      media,
      onchange: null,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent: () => false,
    }));
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
}
