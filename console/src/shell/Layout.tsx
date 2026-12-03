import { Outlet } from "react-router";

import { SessionBanner } from "./SessionBanner.js";
import { Sidebar } from "./Sidebar.js";
import { TopBar } from "./TopBar.js";

/** The page frame: sidebar, top bar, session banner and the current page. */
export function Layout() {
  return (
    <div className="fort-shell">
      <Sidebar />
      <div className="fort-main">
        <TopBar />
        <SessionBanner />
        <main className="fort-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

/** Any path that isn't a console route. */
export function NotFound() {
  return (
    <div className="fort-page">
      <h1>Not found</h1>
      <p className="fort-placeholder">There is no console page at this address.</p>
    </div>
  );
}
