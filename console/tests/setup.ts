import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

// findBy*/waitFor give up after 1 s by default, which CI's small runners overran (SPA-603).
configure({ asyncUtilTimeout: 5_000 });

afterEach(() => {
  cleanup();
});
