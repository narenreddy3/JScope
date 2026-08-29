// examples/spa-routes.js — routes acceptance fixture (target: 7 routes)
// React Router style with nested admin section + a redirect + angular-lazy.
const routes = [
  { path: "/", element: Home },
  { path: "/login", element: Login },
  {
    path: "/admin",
    element: AdminLayout,
    children: [
      { path: "users/:id/edit", element: EditUser },
      { path: "billing/export", loadChildren: () => import("./billing") },
    ],
  },
  { path: "/old-dashboard", redirectTo: "/admin" },
  { path: "/docs/:section", element: Docs },
];
