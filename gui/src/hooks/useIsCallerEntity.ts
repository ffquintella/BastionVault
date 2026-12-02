import { useEffect } from "react";

import { useAuthStore } from "../stores/authStore";
import { useEntityDirectoryStore } from "../stores/entityDirectoryStore";

/**
 * Returns a predicate: "is this `entity_id` the signed-in caller?"
 *
 * An entity id is namespace-scoped, so the same login is a different entity
 * in every namespace. An object stamped in `dti/esi` carries that
 * namespace's id while the session (bound to root) carries root's, and a bare
 * id comparison never matches. When the ids differ the id still names the
 * caller if its alias in the active namespace is the caller's own login (same
 * mount and name). GUI display and gating only — the API authorizes.
 */
export function useIsCallerEntity(): (entityId: string | undefined) => boolean {
  const callerId = useAuthStore((s) => s.entityId);
  const primaryMount = useAuthStore((s) => s.primaryMount);
  const primaryName = useAuthStore((s) => s.primaryName);
  const ensureLoaded = useEntityDirectoryStore((s) => s.ensureLoaded);
  const lookup = useEntityDirectoryStore((s) => s.lookup);
  // Re-render once the directory fills.
  useEntityDirectoryStore((s) => s.loaded);

  useEffect(() => {
    void ensureLoaded();
  }, [ensureLoaded]);

  return (entityId) => {
    if (!entityId) return false;
    if (callerId !== "" && entityId === callerId) return true;
    if (primaryMount === "" || primaryName === "") return false;
    const alias = lookup(entityId);
    return alias?.mount === primaryMount && alias?.name === primaryName;
  };
}
