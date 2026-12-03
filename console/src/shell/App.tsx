import type { Transport } from "@connectrpc/connect";
import { Suspense, useState } from "react";
import { createBrowserRouter, type RouteObject, RouterProvider } from "react-router";

import { ClientsProvider } from "../api/clients.js";
import type { SessionLifetime } from "../api/lifetime.js";
import type { Session } from "../api/session.js";
import { BannerContext, type BannerState } from "./banner.js";
import { Layout, NotFound } from "./Layout.js";
import { ROUTES } from "./routes.js";

/** The route objects of the console: the shell around every §2.4 screen. */
function appRoutes(): RouteObject[] {
  return [
    {
      element: <Layout />,
      children: [
        ...ROUTES.map((r) => ({
          path: r.path,
          handle: r,
          element: (
            <Suspense fallback={<div className="fort-page" aria-busy="true" />}>
              <r.Page />
            </Suspense>
          ),
        })),
        { path: "*", element: <NotFound /> },
      ],
    },
  ];
}

/** Builds the router from the route objects; tests pass `createMemoryRouter`. */
export type RouterFactory = (routes: RouteObject[]) => ReturnType<typeof createBrowserRouter>;

/** The console with its transport and session, from SessionGate, the demo or a test. */
export function App({
  transport,
  session,
  lifetime,
  banner = { kind: "none" },
  routerFactory = createBrowserRouter,
}: {
  readonly transport: Transport;
  readonly session: Session;
  readonly lifetime: SessionLifetime;
  readonly banner?: BannerState;
  readonly routerFactory?: RouterFactory;
}) {
  const [router] = useState(() => routerFactory(appRoutes()));
  return (
    <ClientsProvider transport={transport} session={session} lifetime={lifetime}>
      <BannerContext.Provider value={banner}>
        <RouterProvider router={router} />
      </BannerContext.Provider>
    </ClientsProvider>
  );
}
