// The page's selection in the URL query (`?project=`, `?server=`, `?provider=`). Built on
// useLocation and useNavigate: react-router's useSearchParams bundles a documentation URL that
// the dist scan refuses (CON-005).
import { useCallback, useMemo } from "react";
import { useLocation, useNavigate } from "react-router";

/** The current query, and a setter that replaces it (empty values dropped). */
export function useQuery(): readonly [URLSearchParams, (next: Readonly<Record<string, string>>) => void] {
  const location = useLocation();
  const navigate = useNavigate();
  const params = useMemo(() => new URLSearchParams(location.search), [location.search]);
  const set = useCallback(
    (next: Readonly<Record<string, string>>) => {
      const q = new URLSearchParams(Object.entries(next).filter(([, v]) => v !== "")).toString();
      void navigate({ search: q === "" ? "" : `?${q}` });
    },
    [navigate],
  );
  return [params, set] as const;
}
