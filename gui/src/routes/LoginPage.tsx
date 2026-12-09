import { useState, useEffect, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { listen } from "@tauri-apps/api/event";
import { open as shellOpen } from "@tauri-apps/plugin-shell";
import { AuthLayout } from "../components/AuthLayout";
import { Modal } from "../components/ui";
import { UnsealModal } from "../components/UnsealModal";
import { SsoMfaStep } from "../components/SsoMfaStep";
import { MACHINE_IDENTITY_MESSAGE } from "../components/SessionMonitor";
import { useAuthStore } from "../stores/authStore";
import { useVaultStore } from "../stores/vaultStore";
import { useNamespaceStore } from "../stores/namespaceStore";
import * as api from "../lib/api";
import { extractError, isVaultSealed } from "../lib/error";

type Tab = "token" | "login" | "oidc";
type LoginStep = "username" | "password";

interface SsoProviderOption {
  mount: string;
  name: string;
  kind: string;
}

export function LoginPage() {
  const navigate = useNavigate();
  // Break-glass entry from the ConnectPage: the machine-identity gate hit a
  // hard error (MIA down, stale signing key, …) and the operator chose the
  // root-token recovery path. Root tokens are server-exempt from the machine
  // requirement, so the token tab is preselected and `finalizeLogin` skips
  // the machine-binding step for root sessions.
  const [searchParams] = useSearchParams();
  const breakGlass = searchParams.get("breakglass") === "1";
  const setAuth = useAuthStore((s) => s.setAuth);
  const sessionExpired = useAuthStore((s) => s.sessionExpired);
  const sessionEndReason = useAuthStore((s) => s.sessionEndReason);
  const loadEntity = useAuthStore((s) => s.loadEntity);
  const rememberSession = useAuthStore((s) => s.rememberSession);
  const landSession = useNamespaceStore((s) => s.landSession);

  /**
   * Run after every successful login (Token, UserPass, FIDO2, SSO).
   * Updates the auth store, kicks off the best-effort entity-self
   * fetch, AND stashes the session under the current vault's
   * `last_used_id` so the Switch-vault flow can resume without a
   * re-login next time. Silent failure to resolve the vault id
   * just means the session isn't cached — login still works.
   */
  async function finalizeLogin(token: string, policies: string[]) {
    let sessionToken = token;
    let sessionPolicies = policies;

    // Combined machine+user auth: when this connection requires machine
    // identity, bind the just-obtained user token to a fresh machine assertion.
    // The server intersects policies, revokes the user token, and returns the
    // combined session token, which becomes the actual session.
    //
    // Root tokens skip the binding: the server's token-store chokepoint
    // exempts them from the machine requirement (break-glass admin), so the
    // binding adds nothing — and attempting it would dead-end the recovery
    // login when the local MIA is exactly what's broken.
    //
    // The requirement is re-read from the server HERE rather than taken from
    // the connect-time snapshot on `remoteProfile`. An operator who enables
    // `require_machine_identity` on a live connection never re-runs the connect
    // flow, so that snapshot still said `false` — the binding was skipped, a
    // plain user token became the session, and the server's chokepoint then
    // refused every request. The login looked like it worked and the vault
    // looked broken. The server is the only authority on this flag; ask it.
    // The connection mode and profile come from the Rust side, which owns the
    // connection, not from the webview store. The store resets to "Embedded" on
    // a store reset or a failed bootstrap while Rust is still connected to the
    // remote server. FIDO2 sign-in does not read `mode`, so it kept working —
    // with the machine binding silently skipped, a plain token as the session,
    // and every request then refused by the server's machine-identity gate. A
    // failed read keeps the store's values rather than guessing.
    let connMode = mode;
    let profile = remoteProfile;
    try {
      const rustMode = await api.getMode();
      // Only a recognised answer overrides the store; anything else is treated
      // like a failed read.
      if ((rustMode === "Remote" || rustMode === "Embedded") && rustMode !== connMode) {
        connMode = rustMode;
        useVaultStore.getState().setMode(rustMode);
      }
      if (connMode === "Remote" && !profile) {
        profile = await api.getRemoteProfile();
        if (profile) setRemoteProfile(profile);
      }
    } catch {
      /* keep the store's view */
    }
    let requireMachine = profile?.require_machine_identity ?? false;
    let audience = profile?.expected_audience || profile?.address || "";
    let miaEnvironment = profile?.mia_environment;
    if (connMode === "Remote" && !policies.includes("root")) {
      const fresh = await api.ferrogateRequirement();
      // Only an answer overrides what we hold. A failed read comes back as
      // `advertised: false` with default fields — treating that as "not
      // required" would let a transport blip silently downgrade the
      // requirement, so we keep the connect-time value instead.
      if (fresh.advertised) {
        requireMachine = fresh.require_machine_identity;
        audience = fresh.expected_audience || profile?.address || "";
        // A profile-pinned MIA environment is the operator's deliberate
        // override and still wins; the server's value only fills a blank.
        miaEnvironment = profile?.mia_environment || fresh.mia_environment;
        // Fold the fresh answer back into the in-memory profile so the rest of
        // the app (and any later login on this connection) stops reading the
        // stale snapshot.
        if (profile) {
          setRemoteProfile({
            ...profile,
            require_machine_identity: requireMachine,
            expected_audience: fresh.expected_audience,
            mia_environment: miaEnvironment,
          });
        }
      }
    }

    if (connMode === "Remote" && requireMachine && !policies.includes("root")) {
      // Sign the DPoP proof with the server's advertised `expected_audience`,
      // matching the connect-time machine gate. Using `address` here would
      // re-introduce the htu mismatch ("DPoP proof does not match the
      // request") on the user-login step.
      const r = await api.ferrogateMachineLogin(
        audience,
        "",
        "ferrogate",
        300,
        token,
        miaEnvironment,
      );
      if (!r.authenticated || !r.client_token) {
        throw new Error(r.message || "Machine identity binding failed");
      }
      // Validate + install the combined token into the Rust-side AppState so
      // it replaces the now-revoked user token as the live session token.
      const resp = await api.remoteLoginToken(r.client_token);
      sessionToken = resp.token;
      sessionPolicies = resp.policies.length > 0 ? resp.policies : r.policies;
    }

    setAuth(sessionToken, sessionPolicies);

    // Multi-tenancy: land the session in the namespace this token is bound to
    // and learn which namespaces it may switch between. A principal restricted
    // to a child namespace gets a token bound there — one that may not operate
    // at root — so without this every post-login fetch would 403 despite a
    // successful sign-in. Awaited (not fire-and-forget) so the namespace header
    // is in place before the dashboard's first fetches go out.
    await landSession();

    try {
      const list = await api.listVaultProfiles();
      if (list.lastUsedId) {
        // Wait for loadEntity so the entity_id also makes it into
        // the cached session — otherwise the first Switch-back
        // loses ownership attribution until the next loadEntity
        // round-trip.
        await loadEntity();
        rememberSession(list.lastUsedId);
      } else {
        loadEntity().catch(() => {});
      }
    } catch {
      loadEntity().catch(() => {});
    }
  }
  const mode = useVaultStore((s) => s.mode);
  const remoteProfile = useVaultStore((s) => s.remoteProfile);
  const setRemoteProfile = useVaultStore((s) => s.setRemoteProfile);
  const setStatus = useVaultStore((s) => s.setStatus);
  const [tab, setTab] = useState<Tab>(breakGlass ? "token" : "login");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Unseal entry point. A sealed barrier blocks every auth backend, so
  // a login attempt against a sealed vault dead-ends with a "sealed"
  // error. When we recognise that error we surface an Unseal action so
  // the operator can unlock the barrier and retry sign-in without
  // leaving the login page.
  const [unsealOpen, setUnsealOpen] = useState(false);
  const sealed = error !== null && isVaultSealed(error);

  // Token form
  const [token, setToken] = useState("");

  // Unified login form
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  // The code field is only shown once the server says this account needs one.
  const [totpRequired, setTotpRequired] = useState(false);
  const [loginStep, setLoginStep] = useState<LoginStep>("username");
  const [fido2Status, setFido2Status] = useState<string | null>(null);

  // PIN modal state
  const [pinModalOpen, setPinModalOpen] = useState(false);
  const [pinValue, setPinValue] = useState("");
  const [pinError, setPinError] = useState<string | null>(null);
  const pinInputRef = useRef<HTMLInputElement>(null);

  // Reset vault state
  const [showResetConfirm, setShowResetConfirm] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState("");
  const [resetting, setResetting] = useState(false);

  // SSO state. The login page never asks the user for mount/role —
  // an admin configures those once via the Settings page + the per-
  // mount auth backend, and the user just picks a provider by name.
  // Providers come from the unauth `sys/sso/providers` endpoint,
  // which returns the empty list when SSO is globally disabled
  // (→ the SSO tab is hidden entirely).
  const [ssoProviders, setSsoProviders] = useState<SsoProviderOption[]>([]);
  const [ssoLoaded, setSsoLoaded] = useState(false);
  const [oidcPhase, setOidcPhase] = useState<"idle" | "consent">("idle");
  const [pendingMount, setPendingMount] = useState<string | null>(null);
  // T590: an SSO login the vault held for its second factor.
  const [ssoMfa, setSsoMfa] = useState<api.SsoMfaChallenge | null>(null);

  // Fetch the SSO provider list on mount. Failure is silent — we
  // just end up with an empty list, the SSO tab hides, and the user
  // falls back to token/password. Backend returns `{enabled, providers}`
  // but a disabled toggle also produces an empty list, so we only
  // need to check the array.
  useEffect(() => {
    let cancelled = false;
    api
      .listSsoProviders()
      .then((result) => {
        if (cancelled) return;
        setSsoProviders(result.enabled ? result.providers : []);
        setSsoLoaded(true);
      })
      .catch(() => {
        if (cancelled) return;
        setSsoProviders([]);
        setSsoLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // If the active tab is SSO but providers disappeared (admin
  // disabled it between loads, or mount was removed), bounce the
  // user back to the default login tab.
  useEffect(() => {
    if (ssoLoaded && tab === "oidc" && ssoProviders.length === 0) {
      setTab("login");
    }
  }, [ssoLoaded, tab, ssoProviders.length]);

  // Listen for FIDO2 status and PIN events
  useEffect(() => {
    const unlistenStatus = listen<string>("fido2-status", (event) => {
      const status = event.payload;
      if (status === "insert-key") setFido2Status("Insert your security key...");
      // Windows runs the ceremony through its own WebAuthn dialog, which
      // handles insert / tap / PIN itself — there is nothing for us to
      // narrate past this point.
      else if (status === "os-prompt") setFido2Status("Follow the Windows security prompt...");
      else if (status === "tap-key") setFido2Status("Tap your security key now...");
      else if (status === "pin-required") setFido2Status("PIN required...");
      else if (status.startsWith("invalid-pin")) setFido2Status("Wrong PIN...");
      else if (status === "pin-auth-blocked") setFido2Status("Too many failed attempts. Unplug and re-insert your key.");
      else if (status === "pin-blocked") setFido2Status("PIN is blocked. Reset your security key.");
      else if (status === "processing") { setFido2Status("Processing..."); setPinModalOpen(false); }
      else if (status === "complete") { setFido2Status(null); setPinModalOpen(false); }
      else setFido2Status(null);
    });
    const unlistenPin = listen<string>("fido2-pin-request", (event) => {
      const payload = event.payload;
      setPinValue("");
      if (payload.startsWith("invalid-pin")) {
        const attempts = payload.split(":")[1];
        setPinError(attempts ? `Wrong PIN. ${attempts} attempts remaining.` : "Wrong PIN. Try again.");
      } else {
        setPinError(null);
      }
      setPinModalOpen(true);
      setTimeout(() => pinInputRef.current?.focus(), 50);
    });
    return () => {
      unlistenStatus.then(fn => fn());
      unlistenPin.then(fn => fn());
    };
  }, []);

  async function handlePinSubmit() {
    if (!pinValue) return;
    setPinModalOpen(false);
    setPinError(null);
    try { await api.fido2SubmitPin(pinValue); } catch { /* ceremony handles */ }
    setPinValue("");
  }

  async function handlePinCancel() {
    setPinModalOpen(false);
    setPinError(null);
    setPinValue("");
    try { await api.fido2SubmitPin(""); } catch { /* ignore */ }
  }

  /**
   * Run the OIDC consent flow in three steps:
   *   1. `oidcLoginStart` binds a loopback listener and asks the
   *      vault's `auth/<mount>/auth_url` endpoint for the IdP URL.
   *   2. Open that URL in the user's real system browser via the
   *      Tauri shell plugin — gets them the familiar IdP consent
   *      page with their existing signed-in session rather than
   *      a blank Tauri popup.
   *   3. `oidcLoginComplete` blocks on the loopback accept loop,
   *      POSTs the returned `code` + `state` to the vault's
   *      `callback`, and returns the minted vault token.
   *
   * Cancellation / transient errors release the loopback listener
   * via `oidcLoginCancel` so the OS port isn't held open for the
   * 5-minute default timeout. The phase state drives the in-flight
   * status text ("Waiting for browser callback…").
   */
  /**
   * Run a sign-in attempt, recovering once from a stale active namespace.
   *
   * The session's active namespace is remembered across launches, so a
   * namespace that was since deleted (or one this server never had) makes the
   * very first request fail with `no such namespace` before any credential is
   * checked — the operator is stuck on the login page. On that specific error
   * the session is put back at root (and the stale cached namespace list
   * dropped) and the attempt retried once. `landSession` then moves the
   * session to the namespace its token is actually bound to, which is root
   * when the principal may operate there and otherwise the first namespace it
   * can.
   */
  async function withStaleNamespaceRecovery<T>(attempt: () => Promise<T>): Promise<T> {
    try {
      return await attempt();
    } catch (err: unknown) {
      if (!/no such namespace/i.test(extractError(err))) throw err;
      useNamespaceStore.getState().reset();
      await api.setActiveNamespace("");
      return await attempt();
    }
  }

  async function handleSsoLogin(provider: SsoProviderOption) {
    setLoading(true);
    setError(null);
    setPendingMount(provider.mount);
    let sessionId: string | null = null;
    try {
      // Role is deliberately omitted — the vault resolves it via
      // `OidcConfig.default_role` on the mount. Admin-side config
      // is the single source of truth for what role an SSO login
      // maps to.
      const start = await api.oidcLoginStart({ mount: provider.mount });
      sessionId = start.sessionId;
      setOidcPhase("consent");
      await shellOpen(start.authUrl);
      const result = await api.oidcLoginComplete({ sessionId });
      // The loopback session is consumed once the callback has run.
      sessionId = null;
      if (result.mfa) {
        // T590: no token yet; the second step below finishes the sign-in.
        setSsoMfa(result.mfa);
        return;
      }
      if (!result.token) throw new Error("The vault issued no token for this sign-in.");
      await finalizeLogin(result.token, result.policies);
      navigate("/dashboard");
    } catch (err: unknown) {
      setError(extractError(err));
      if (sessionId) {
        try {
          await api.oidcLoginCancel(sessionId);
        } catch {
          /* best-effort cleanup */
        }
      }
    } finally {
      setOidcPhase("idle");
      setPendingMount(null);
      setLoading(false);
    }
  }

  async function handleTokenLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      // The two backend commands diverge on which AppState slot they
      // read: `login_token` validates against the in-process embedded
      // vault, `remote_login_token` against the connected HTTP client.
      // Routing on `mode` here is what stops "Vault not open" from
      // surfacing when the user is signed into a remote server.
      await withStaleNamespaceRecovery(async () => {
        const result =
          mode === "Remote"
            ? await api.remoteLoginToken(token)
            : await api.loginToken(token);
        await finalizeLogin(result.token, result.policies);
      });
      navigate("/dashboard");
    } catch (err: unknown) {
      setError(extractError(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleContinue(e: React.FormEvent) {
    e.preventDefault();
    if (!username) return;
    setLoading(true);
    setError(null);
    try {
      // Try to start FIDO2 login — if user has keys, this succeeds
      await withStaleNamespaceRecovery(async () => {
        const result = await api.fido2NativeLogin(username);
        await finalizeLogin(result.token, result.policies);
      });
      navigate("/dashboard");
    } catch (fido2Err: unknown) {
      const errMsg = extractError(fido2Err);
      // If the error indicates no FIDO2 keys or FIDO2 not set up, fall back to password
      const lower = errMsg.toLowerCase();
      if (lower.includes("credential not found") || lower.includes("not configured") || lower.includes("no credentials") || lower.includes("no security key")) {
        setLoginStep("password");
        setLoading(false);
        return;
      }
      // Real FIDO2 error (cancelled, PIN blocked, etc.)
      setError(errMsg);
    } finally {
      setLoading(false);
    }
  }

  async function handlePasswordLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await withStaleNamespaceRecovery(async () => {
        const result =
          mode === "Remote"
            ? await api.remoteLoginUserpass(username, password, totpCode)
            : await api.loginUserpass(username, password, totpCode);
        await finalizeLogin(result.token, result.policies);
      });
      navigate("/dashboard");
    } catch (err: unknown) {
      const msg = extractError(err);
      if (!totpCode && /TOTP code is required/i.test(msg)) {
        setTotpRequired(true);
        setError("Enter the code from your authenticator app.");
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  }

  function handleBack() {
    setLoginStep("username");
    setPassword("");
    setTotpCode("");
    setTotpRequired(false);
    setError(null);
  }

  function handleSwitchVault() {
    navigate("/connect?choose=1");
  }

  async function handleReset() {
    setResetting(true);
    setError(null);
    try {
      await api.resetVault();
      setShowResetConfirm(false);
      setResetConfirmText("");
      navigate("/init");
    } catch (e: unknown) {
      setError(extractError(e));
    } finally {
      setResetting(false);
    }
  }

  // The SSO tab only surfaces when the admin toggle is on AND at
  // least one SSO-capable auth mount is configured. Zero providers
  // ⇒ hide entirely — the login page should never advertise a
  // feature the user can't actually use.
  const tabs: { id: Tab; label: string }[] = [
    { id: "login", label: "Login" },
    { id: "token", label: "Token" },
    ...(ssoProviders.length > 0
      ? [{ id: "oidc" as const, label: "SSO" }]
      : []),
  ];

  return (
    <AuthLayout title="Sign In" subtitle="Authenticate to your vault">
      {/* Tabs */}
      <div className="flex border-b border-[var(--color-border)] mb-4 -mx-6 px-6">
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => {
              setTab(t.id);
              setError(null);
              setLoginStep("username");
              setPassword("");
            }}
            className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
              tab === t.id
                ? "border-[var(--color-primary)] text-[var(--color-primary)]"
                : "border-transparent text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Explain an automatic bounce from a protected page: the
          session monitor tore the session down because the token
          expired or was revoked. Suppressed once a real login error
          takes over the slot. Cleared on the next successful login. */}
      {sessionExpired && !error && (
        <div className="mb-4 p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg text-amber-400 text-sm">
          {sessionEndReason === "machine-identity"
            ? MACHINE_IDENTITY_MESSAGE
            : "Your session expired. Please sign in again."}
        </div>
      )}

      {/* Break-glass hint: reached from the ConnectPage after the machine
          gate failed hard. Only the root token can get past the server's
          machine requirement, so steer the operator there explicitly. */}
      {breakGlass && !error && (
        <div className="mb-4 p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg text-amber-400 text-sm">
          The machine identity check failed on this host, but root tokens are
          exempt from it. Sign in with the root token to recover — other
          logins will be rejected by the server until the machine gate works
          again.
        </div>
      )}

      {error && (
        <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400 text-sm">
          <p>{error}</p>
          {sealed && (
            <button
              type="button"
              onClick={() => setUnsealOpen(true)}
              className="mt-2 w-full py-2 bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 rounded-lg text-sm font-medium transition-colors"
            >
              Unseal vault
            </button>
          )}
        </div>
      )}

      {tab === "token" && (
        <form onSubmit={handleTokenLogin} className="space-y-4">
          <div>
            <label className="block text-sm text-[var(--color-text-muted)] mb-1">
              Token
            </label>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="hvs.xxxxx..."
              className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[var(--color-primary)]"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !token}
            className="w-full py-2.5 bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] disabled:opacity-50 text-white rounded-lg font-medium transition-colors"
          >
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>
      )}

      {tab === "oidc" && ssoMfa && (
        <SsoMfaStep
          challenge={ssoMfa}
          onDone={async (t, p) => {
            await finalizeLogin(t, p);
            setSsoMfa(null);
            navigate("/dashboard");
          }}
          onCancel={() => setSsoMfa(null)}
        />
      )}

      {tab === "oidc" && !ssoMfa && (
        <div className="space-y-3">
          <p className="text-xs text-[var(--color-text-muted)]">
            Sign in through your organization's identity provider. A new
            browser window will open for consent; come back here once
            you've approved.
          </p>
          <div className="space-y-2">
            {ssoProviders.map((p) => {
              const isPending = pendingMount === p.mount;
              return (
                <button
                  key={p.mount}
                  type="button"
                  onClick={() => handleSsoLogin(p)}
                  disabled={loading}
                  className="w-full py-2.5 px-4 bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] disabled:opacity-50 text-white rounded-lg font-medium transition-colors text-left flex items-center justify-between gap-2"
                >
                  <span>
                    {isPending
                      ? oidcPhase === "consent"
                        ? `Waiting for ${p.name}…`
                        : `Opening ${p.name}…`
                      : `Sign in with ${p.name}`}
                  </span>
                  {isPending && (
                    <span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin shrink-0" />
                  )}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {tab === "login" && loginStep === "username" && (
        <form onSubmit={handleContinue} className="space-y-4">
          <div>
            <label className="block text-sm text-[var(--color-text-muted)] mb-1">
              Username
            </label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="alice"
              className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[var(--color-primary)]"
              autoFocus
            />
          </div>
          <p className="text-xs text-[var(--color-text-muted)]">
            If your account has a security key, you'll be prompted to use it. Otherwise, you'll enter your password.
          </p>
          <button
            type="submit"
            disabled={loading || !username}
            className="w-full py-2.5 bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] disabled:opacity-50 text-white rounded-lg font-medium transition-colors flex items-center justify-center gap-2"
          >
            {loading ? (
              <>
                <span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
                {fido2Status || "Checking for security key..."}
              </>
            ) : (
              "Continue"
            )}
          </button>
        </form>
      )}

      {tab === "login" && loginStep === "password" && (
        <form onSubmit={handlePasswordLogin} className="space-y-4">
          <div className="flex items-center gap-2 mb-2">
            <button
              type="button"
              onClick={handleBack}
              className="text-[var(--color-text-muted)] hover:text-[var(--color-text)] text-sm"
            >
              &larr;
            </button>
            <span className="text-sm text-[var(--color-text-muted)]">
              Signing in as <span className="text-[var(--color-text)] font-medium">{username}</span>
            </span>
          </div>
          <div>
            <label className="block text-sm text-[var(--color-text-muted)] mb-1">
              Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[var(--color-primary)]"
              autoFocus
            />
          </div>
          {totpRequired && (
          <div>
            <label className="block text-sm text-[var(--color-text-muted)] mb-1">
              Authenticator code
            </label>
            <input
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="123456"
              className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[var(--color-primary)]"
              autoFocus
            />
          </div>
          )}
          <button
            type="submit"
            disabled={loading || !password}
            className="w-full py-2.5 bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] disabled:opacity-50 text-white rounded-lg font-medium transition-colors"
          >
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>
      )}

      {/* Footer actions */}
      <div className="mt-6 pt-4 border-t border-[var(--color-border)] flex items-center justify-between">
        <button
          onClick={handleSwitchVault}
          className="text-xs text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
        >
          Switch vault
        </button>

        {mode === "Embedded" && (
          <>
            {!showResetConfirm ? (
              <button
                onClick={() => setShowResetConfirm(true)}
                className="text-xs text-red-400/60 hover:text-red-400 transition-colors"
              >
                Reset vault
              </button>
            ) : null}
          </>
        )}
      </div>

      {/* Reset confirmation */}
      {showResetConfirm && (
        <div className="mt-3 p-4 bg-red-500/10 border border-red-500/30 rounded-lg space-y-3">
          <div className="flex items-start gap-2">
            <span className="text-red-400 text-lg leading-none mt-0.5">!</span>
            <div>
              <p className="text-red-400 font-medium text-sm">
                This will permanently destroy all vault data
              </p>
              <p className="text-red-400/70 text-xs mt-1">
                All secrets, keys, users, policies, and configuration will be
                irreversibly deleted. This cannot be undone.
              </p>
            </div>
          </div>

          <div>
            <label className="block text-xs text-red-400/70 mb-1">
              Type <span className="font-mono font-bold">RESET</span> to confirm
            </label>
            <input
              type="text"
              value={resetConfirmText}
              onChange={(e) => setResetConfirmText(e.target.value)}
              placeholder="RESET"
              className="w-full bg-[var(--color-bg)] border border-red-500/30 rounded-lg px-3 py-2 text-sm font-mono text-red-400 placeholder:text-red-400/30"
            />
          </div>

          <div className="flex gap-2">
            <button
              onClick={() => {
                setShowResetConfirm(false);
                setResetConfirmText("");
              }}
              className="flex-1 py-2 bg-[var(--color-surface-hover)] text-[var(--color-text-muted)] rounded-lg text-sm transition-colors hover:bg-[var(--color-border)]"
            >
              Cancel
            </button>
            <button
              onClick={handleReset}
              disabled={resetConfirmText !== "RESET" || resetting}
              className="flex-1 py-2 bg-red-600 hover:bg-red-700 disabled:opacity-40 disabled:cursor-not-allowed text-white rounded-lg text-sm font-medium transition-colors"
            >
              {resetting ? "Resetting..." : "Destroy & Reset"}
            </button>
          </div>
        </div>
      )}

      {/* Unseal dialog — reached from the sealed-error CTA. On a
          successful unseal the barrier is open, so we clear the error
          and close the dialog; the operator can then sign in. Remote
          multi-share setups keep the dialog open until every share is
          submitted (status stays sealed). */}
      <UnsealModal
        open={unsealOpen}
        onClose={() => setUnsealOpen(false)}
        mode={mode}
        onUnsealed={(st) => {
          setStatus(st);
          if (!st.sealed) {
            setUnsealOpen(false);
            setError(null);
          }
        }}
      />

      {/* PIN Entry Modal */}
      <Modal
        open={pinModalOpen}
        onClose={handlePinCancel}
        title="Security Key PIN"
        size="sm"
        actions={
          <>
            <button
              onClick={handlePinCancel}
              className="px-4 py-2 text-sm text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors"
            >
              Cancel
            </button>
            <button
              onClick={handlePinSubmit}
              disabled={!pinValue}
              className="px-4 py-2 text-sm bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] disabled:opacity-50 text-white rounded-lg font-medium transition-colors"
            >
              Submit
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-sm text-[var(--color-text-muted)]">
            Your security key requires a PIN to continue.
          </p>
          {pinError && (
            <p className="text-sm text-red-400 font-medium">
              {pinError}
            </p>
          )}
          <input
            ref={pinInputRef}
            type="password"
            value={pinValue}
            onChange={(e) => setPinValue(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && pinValue) handlePinSubmit(); }}
            placeholder="Enter PIN"
            className="w-full px-3 py-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:ring-2 focus:ring-[var(--color-primary)]"
            autoComplete="off"
          />
        </div>
      </Modal>
    </AuthLayout>
  );
}
