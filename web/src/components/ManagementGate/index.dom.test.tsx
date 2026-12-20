// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../api/error";
import english from "../../locales/en-US";
import ManagementGate from ".";

const fixture = vi.hoisted(() => ({
  kind: "https" as "https" | "network",
  check: vi.fn(),
}));

// Exercise the real gate and captions; session transport and HTTP refusal have
// separate client tests. No account, secret or actual API is used here.
vi.mock("../../auth/context", () => ({
  useManagement: () => ({
    controller: { check: fixture.check },
    state: {
      phase: "error",
      busy: false,
      session: null,
      error: new ApiError(fixture.kind),
    },
  }),
}));
vi.mock("../../hooks/useMessages", () => ({
  useMessages: () => ({ t: (key: keyof typeof english) => english[key] }),
}));

beforeEach(() => {
  fixture.kind = "https";
  fixture.check.mockReset().mockResolvedValue(undefined);
});

describe("management connection guidance", () => {
  it("explains the required HTTPS address without an ineffective retry", () => {
    render(
      <ManagementGate>
        <div>Protected management content</div>
      </ManagementGate>,
    );
    expect(screen.getByText(english["auth.httpsTitle"])).toBeTruthy();
    expect(screen.getByText(english["auth.httpsRequired"])).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: english["api.retry"] }),
    ).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByText("Protected management content")).toBeNull();
    expect(fixture.check).not.toHaveBeenCalled();
  });

  it("retains an explicit retry for a transient network failure", () => {
    fixture.kind = "network";
    render(<ManagementGate>{null}</ManagementGate>);
    expect(screen.getByText(english["auth.unavailable"])).toBeTruthy();
    expect(screen.getByText(english["api.network"])).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: english["api.retry"] }));
    expect(fixture.check).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(english["auth.httpsTitle"])).toBeNull();
  });
});
