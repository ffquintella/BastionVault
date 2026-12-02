import { create } from "zustand";
import * as api from "../lib/api";
import { useNamespaceStore } from "./namespaceStore";
import { clearCache } from "../lib/cache";
import { clearConnectAccessCache } from "../lib/connectValidation";
import { stopChangeWatcher } from "../lib/changeWatcher";

/**
 * Snapshot of the post-login auth state for a single vault. Kept in
 * memory and re-hydrated from the Rust-side `AppState` on app boot
 * via `bootstrapAuth`. The Rust process owns the active bv-client
 * (and its token) across webview reloads — focus-triggered re-paints
 * (e.g. the MCP screenshot path), Vite HMR, and `location.reload()`
 * all drop in-memory React state, but the Rust client survives. By
 * making Rust the source of truth and re-fetching policies on every
 * boot, the UI stays authenticated without persisting a token to
 * `localStorage`/`sessionStorage` (which is brittle: the screenshot
 * path was clearing sessionStorage in practice, and `localStorage`
 * across launches conflicts with the "tokens are ephemeral to the
 * running process" model).
 */
interface VaultSession {
  token: string;
  policies: string[];
  entityId: string;
  principal: string;
  /** Wall-clock seconds at which we remembered this session. Used
   *  only for diagnostics today; a future rev could prune stale
   *  entries automatically. */
  rememberedAt: number;
}

/** See [`AuthState.sessionEndReason`]. */
export type SessionEndReason = "expired" | "machine-identity";

interface AuthState {
  token: string | null;
  policies: string[];
  isAuthenticated: boolean;
  /**
   * True while the boot-time `bootstrapAuth` call is in flight. The
   * route guard waits for this to flip false before bouncing an
   * unauthenticated user to `/login`, so a webview reload during a
   * protected route does not flicker through the login screen on
   * its way back to the dashboard.
   */
  bootstrapping: boolean;
  /**
   * Set true when the session monitor detects the active token has
   * expired or been revoked and tears the session down. The login
   * page reads this to explain *why* the operator landed back there
   * ("Your session expired") instead of a silent bounce. Cleared by
   * `setAuth` (a fresh login) and on `clearAuth` (deliberate logout).
   */
  sessionExpired: boolean;
  /**
   * Why the session was torn down, set together with `sessionExpired`.
   * `"machine-identity"` means the token was refused because the server
   * requires a machine-bound token and this one is not; the operator must sign
   * in again so the login binds the machine. `"expired"` is a genuine expiry
   * or revocation. `null` while signed in or after a deliberate logout.
   */
  sessionEndReason: SessionEndReason | null;
  /** Stable entity_id for the logged-in user, used by ownership and sharing features. */
  entityId: string;
  /** Principal username (UserPass) or role name (AppID); for display only. */
  principal: string;
  /**
   * The login alias (`userpass/` + `felipe`) the entity was created from. An
   * entity id is namespace-scoped, so the same login has a different id in
   * every namespace; ownership checks fall back to this pair when the ids
   * differ. Empty until `loadEntity` resolves.
   */
  primaryMount: string;
  primaryName: string;
  /**
   * Per-vault-id session cache. When the operator flips between
   * saved vaults via the sidebar's Switch button, we stash the
   * current session under the source vault's id and try to restore
   * the target vault's cached session before sending the user to
   * `/login`. Empty until a successful login runs at least once
   * per vault in this session.
   */
  sessions: Record<string, VaultSession>;
  setAuth: (token: string, policies: string[]) => void;
  clearAuth: () => void;
  /**
   * Tear down the session because the token expired/was revoked while
   * in use. Like `clearAuth` but raises the `sessionExpired` flag so
   * the login page can surface the reason. The route guard then
   * bounces any protected page to `/login`.
   */
  expireSession: (reason?: SessionEndReason) => void;
  /**
   * Re-hydrate auth from the Rust-side `AppState`. Idempotent —
   * called once on app mount (see App.tsx) and short-circuits if a
   * token is already in memory. On success, also runs `loadEntity`
   * so owner-aware UI has `entityId` immediately.
   */
  bootstrapAuth: () => Promise<void>;
  /** Populate `entityId` + `principal` by calling `identity/entity/self`. */
  loadEntity: () => Promise<void>;
  /** Stash the current auth fields under `vaultId` so a subsequent
   *  `restoreSession(vaultId)` can short-circuit the login flow. */
  rememberSession: (vaultId: string) => void;
  /** Try to restore the cached session for `vaultId`. Validates the
   *  stashed token against the currently-open vault via
   *  `login_token`, which re-installs it in the Rust-side AppState;
   *  returns true on success. Returns false silently (and drops the
   *  stale cache entry) if the token no longer authenticates. */
  restoreSession: (vaultId: string) => Promise<boolean>;
  /** Drop every cached per-vault session. Called on a deliberate
   *  sign-out so a subsequent re-open of the same vault can't silently
   *  resurrect the just-ended session via `restoreSession`. */
  clearSessions: () => void;
}

export const useAuthStore = create<AuthState>((set, get) => ({
  token: null,
  policies: [],
  isAuthenticated: false,
  // Start "bootstrapping" so the route guard does not bounce a
  // returning user to `/login` during the first paint while the
  // Rust query is still in flight. App.tsx clears this on completion.
  bootstrapping: true,
  entityId: "",
  principal: "",
  primaryMount: "",
  primaryName: "",
  sessionExpired: false,
  sessionEndReason: null,
  sessions: {},
  setAuth: (token, policies) =>
    set({
      token,
      policies,
      isAuthenticated: true,
      bootstrapping: false,
      sessionExpired: false,
      sessionEndReason: null,
    }),
  clearAuth: () => {
    // Cached listing metadata was read under the outgoing token's
    // authorization; the next session must not be served any of it. The
    // change watcher goes with it — its epochs belonged to that session's
    // server, and polling with a dead token is pure noise.
    clearCache();
    // Same reasoning for the connect-access verdicts: they were resolved
    // against the outgoing token's grants.
    clearConnectAccessCache();
    stopChangeWatcher();
    set({
      token: null,
      policies: [],
      isAuthenticated: false,
      bootstrapping: false,
      sessionExpired: false,
      sessionEndReason: null,
      entityId: "",
      principal: "",
      primaryMount: "",
      primaryName: "",
    });
  },
  expireSession: (reason: SessionEndReason = "expired") => {
    // No-op if already signed out, so a stray poll after a manual
    // logout can't resurrect the "session expired" banner.
    if (!get().isAuthenticated) return;
    clearCache();
    // Same reasoning for the connect-access verdicts: they were resolved
    // against the outgoing token's grants.
    clearConnectAccessCache();
    stopChangeWatcher();
    set({
      token: null,
      policies: [],
      isAuthenticated: false,
      bootstrapping: false,
      sessionExpired: true,
      sessionEndReason: reason,
      entityId: "",
      principal: "",
      primaryMount: "",
      primaryName: "",
    });
  },
  bootstrapAuth: async () => {
    if (get().isAuthenticated) {
      set({ bootstrapping: false });
      return;
    }
    try {
      const token = await api.getCurrentToken();
      if (!token) {
        set({ bootstrapping: false });
        return;
      }
      // Re-run the token validation path against the live AppState.
      // Cheap (one `auth/token/lookup-self` round-trip) and returns
      // the current effective policy list — important because the
      // operator may have edited policies between webview reloads.
      const resp = await api.loginToken(token);
      set({
        token: resp.token,
        policies: resp.policies,
        isAuthenticated: true,
        bootstrapping: false,
      });
      // Best-effort follow-up: populate entity_id for owner-aware UI.
      void get().loadEntity();
    } catch {
      // The Rust side has no token, or it no longer authenticates.
      // Leave the store unauthenticated; the route guard will bounce
      // protected pages to `/login`.
      set({ bootstrapping: false });
    }
  },
  loadEntity: async () => {
    if (!get().isAuthenticated) return;
    try {
      const self = await api.getEntitySelf();
      set({
        entityId: self.entity_id ?? "",
        principal: self.username || self.role_name || "",
        primaryMount: self.primary_mount ?? "",
        primaryName: self.primary_name ?? "",
      });
    } catch {
      // Best-effort: leave entityId empty. Owner-aware UI will show
      // "unknown" rather than silently claiming nothing is owned.
    }
  },
  rememberSession: (vaultId) => {
    if (!vaultId) return;
    const s = get();
    if (!s.token || !s.isAuthenticated) return;
    set({
      sessions: {
        ...s.sessions,
        [vaultId]: {
          token: s.token,
          policies: s.policies,
          entityId: s.entityId,
          principal: s.principal,
          rememberedAt: Math.floor(Date.now() / 1000),
        },
      },
    });
  },
  restoreSession: async (vaultId) => {
    const s = get();
    const cached = s.sessions[vaultId];
    if (!cached) return false;
    try {
      // Re-install the cached token into the Rust-side AppState and
      // prove it still authenticates against the newly-opened vault.
      // `loginToken` calls `auth/token/lookup-self` which any valid
      // token can serve and an invalid one cannot — so a failure
      // here means the token was revoked / expired between sessions.
      const resp = await api.loginToken(cached.token);
      set({
        token: resp.token,
        policies: resp.policies.length > 0 ? resp.policies : cached.policies,
        isAuthenticated: true,
        bootstrapping: false,
        entityId: cached.entityId,
        principal: cached.principal,
      });
      // Multi-tenancy: the vault switch reset the namespace state to root, but a
      // restored tenant token is bound to its own namespace and may not operate
      // at root — land the session back where the token belongs, exactly as a
      // fresh login does.
      await useNamespaceStore.getState().landSession();
      return true;
    } catch {
      // Stale entry — drop it so we don't keep trying on every switch.
      const next = { ...s.sessions };
      delete next[vaultId];
      set({ sessions: next });
      return false;
    }
  },
  clearSessions: () => set({ sessions: {} }),
}));
