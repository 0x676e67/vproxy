import { describe, expect, it } from "vitest";
import { filterNodes, needsAttention, observedConnections } from "./nodes";
import { createPendingNode, createSampleNodes } from "./samples";

describe("local node presentation model", () => {
  it("keeps missing observations distinct from a measured zero", () => {
    const unknown = createPendingNode({
      name: "pending",
      region: "",
      parentId: null,
    });
    const measured = createSampleNodes()[0]!;
    expect(observedConnections([])).toBeNull();
    expect(observedConnections([unknown])).toBeNull();
    expect(
      observedConnections([
        unknown,
        { ...measured, metrics: { ...measured.metrics!, connections: 0 } },
      ]),
    ).toBe(0);
  });

  it("finds a child by parent identity, renamed parent or custom region", () => {
    const parent = { ...createSampleNodes()[0]!, name: "New display name" };
    const child = createPendingNode({
      name: "child",
      region: "Test Region",
      parentId: parent.id,
    });
    const nodes = [parent, child];
    expect(filterNodes(nodes, "new display", "all")).toEqual(nodes);
    expect(filterNodes(nodes, parent.id, "all")).toEqual(nodes);
    expect(filterNodes(nodes, "test region", "all")).toEqual([child]);
  });

  it("matches both region languages independently of the active UI locale", () => {
    const nodes = createSampleNodes();
    const idsFor = (query: string) =>
      filterNodes(nodes, query, "all").map((node) => node.id);

    expect(idsFor("Tokyo")).toEqual(["jp-edge-01"]);
    expect(idsFor("东京")).toEqual(idsFor("Tokyo"));
    expect(idsFor("  ＴＯＫＹＯ  ")).toEqual(idsFor("Tokyo"));
  });

  it("separates pending enrollment from lost management connectivity", () => {
    const pending = createPendingNode({
      name: "new-edge",
      region: "",
      parentId: null,
    });
    const disconnected = createSampleNodes().find(
      (node) => node.control === "disconnected",
    )!;
    const nodes = [pending, disconnected];
    expect(filterNodes(nodes, "", "disconnected")).toEqual([disconnected]);
    expect(filterNodes(nodes, "", "attention")).toEqual(nodes);
    expect(observedConnections(nodes)).toBeNull();
  });

  it("flags uncertain health and unapplied configuration independently", () => {
    const node = createSampleNodes()[0]!;
    expect(needsAttention(node)).toBe(false);
    expect(needsAttention({ ...node, appliedRevision: null })).toBe(true);
    const health = node.ipv4!;
    expect(
      needsAttention({
        ...node,
        ipv4: { ...health, healthy: health.healthy - 1, unknown: 1 },
      }),
    ).toBe(true);
  });
});
