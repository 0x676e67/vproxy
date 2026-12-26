const management = [
  { path: "/users", name: "users", icon: "TeamOutlined", component: "./Users" },
  {
    path: "/service",
    name: "service",
    icon: "ApiOutlined",
    component: "./Service",
  },
  {
    path: "/traffic",
    name: "traffic",
    icon: "AreaChartOutlined",
    component: "./Traffic",
  },
  {
    path: "/alerts",
    name: "alerts",
    icon: "AlertOutlined",
    component: "./Alerts",
  },
  {
    path: "/logs",
    name: "logs",
    icon: "FileSearchOutlined",
    component: "./Logs",
  },
  {
    path: "/resources",
    name: "resources",
    icon: "DatabaseOutlined",
    component: "./Resources",
  },
];

export default function createRoutes(demo: boolean) {
  return [
    { path: "/", redirect: "/nodes" },
    {
      path: "/nodes",
      name: "nodes",
      icon: "ClusterOutlined",
      component: "./Nodes",
    },
    // The demo has no session provider. Keep live pages out of its route graph.
    ...management.map((route) =>
      demo ? { ...route, component: "./DemoUnavailable" } : route,
    ),
    { path: "*", component: "./NotFound", layout: false },
  ];
}
