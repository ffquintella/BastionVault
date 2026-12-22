// Third Party Sharing (T614, features/third-party-sharing.md; routes in
// docs/api.md). Typed wrappers for the Tauri commands, which pin every request
// to `/v2/third-party/...` in the root namespace, plus the dialog's pure helpers.

// A grant's token is returned once by `tpCreateGrant`. It lives in the dialog's
// state only: never in a store, storage, a URL the app navigates to, or the
// console. The viewer address remembered per viewer is not a secret.
import { invoke } from "./invoke";
import { extractError } from "./error";

export type GrantKind = "static" | "dynamic";
/** T615: an offline grant carries its static secret inside the token. */
export type GrantMode = "online" | "offline";
/** `released`: an offline grant, whose uses only its viewer sees (T615). */
export type GrantState =
  | "issued"
  | "activated"
  | "active"
  | "released"
  | "exhausted"
  | "expired"
  | "revoked"
  | "locked";
export type LeaseState = "live" | "revoked" | "gone" | "revoke_deferred" | "revoke_failed";

/** Data plus the engine's warnings (static risk, "shown once", failed lease revokes). */
export interface TpResponse<T> {
  data: T;
  warnings: string[];
}

export interface TpList<I> {
  keys: string[];
  key_info: Record<string, I>;
}

export interface ViewerInfo {
  fingerprint: string;
  epoch: number;
  disabled: boolean;
  /** T615 and later servers: whether offline grants may target this viewer. */
  offline_allowed?: boolean;
}

export interface Viewer extends ViewerInfo {
  name: string;
  kem_public_key: string;
  dsa_public_key: string;
  created_at: number;
  updated_at: number;
}

export interface ViewerKeys {
  kem_public_key: string;
  dsa_public_key: string;
  fingerprint: string;
}

export interface SigningKey {
  algorithm: string;
  public_key: string;
  fingerprint: string;
  created_at: number;
}

/** A grant as `LIST grants` summarises it. */
export interface GrantInfo {
  viewer: string;
  kind: GrantKind;
  /** T615 and later servers; absent means online. */
  mode?: GrantMode;
  state: GrantState;
  /** `null` for an offline grant: only its viewer counts them. */
  uses: number | null;
  max_uses: number;
  not_after: number;
  label: string;
  /** T614 and later servers. */
  created_by?: string;
  created_at?: number;
  item_path?: string;
}

export interface GrantItem {
  type: "kv" | "dynamic_role";
  path: string;
  field: string | null;
  version: number | null;
}

export interface GrantLease {
  lease_id: string;
  use: number;
  issued_at: number;
  expires_at: number;
  state: LeaseState;
  ended_at: number | null;
  failed_attempts: number;
}

export interface Grant {
  id: string;
  viewer: string;
  viewer_epoch: number;
  kind: GrantKind;
  mode?: GrantMode;
  item: GrantItem;
  label: string;
  state: GrantState;
  /** `null` for an offline grant, like `failures`. */
  uses: number | null;
  max_uses: number;
  failures: number | null;
  max_failures: number;
  created_at: number;
  not_after: number;
  claim_code_required: boolean;
  acknowledged_static_risk: boolean;
  acknowledged_offline_risk?: boolean;
  created_by: string;
  activated_at: number | null;
  last_reveal_at: number | null;
  ended_at: number | null;
  leases?: GrantLease[];
}

/** The create answer: the grant and its token, returned once. */
export interface CreatedGrant extends Grant {
  token: string;
}

export interface NewGrantRequest {
  viewer: string;
  item_path: string;
  kind: GrantKind;
  field?: string | null;
  version?: number | null;
  max_uses: number;
  /** Seconds. */
  ttl: number;
  acknowledge_static_risk: boolean;
  label?: string | null;
  claim_code?: string | null;
  /** Online when absent. */
  mode?: GrantMode;
  acknowledge_offline_risk?: boolean;
}

// ── Bounds (the engine's, `model.rs`; it refuses, never clamps) ─────

export const MIN_USES = 1;
export const MAX_USES = 100;
export const DEFAULT_USES = 1;
export const MIN_TTL_SECS = 60;
export const MAX_TTL_SECS = 30 * 86_400;
export const DEFAULT_TTL_SECS = 86_400;
export const MAX_LABEL_LEN = 128;
export const MIN_CLAIM_CODE_LEN = 6;
export const MAX_CLAIM_CODE_LEN = 128;

/** The engine's warning, word for word (`service.rs`, STATIC_RISK_WARNING). */
export const STATIC_RISK_WARNING =
  "Static passwords stay valid after this share ends and cannot be taken back. " +
  "Dynamic credentials are safer: they are created for this share and revoked when it ends.";

/** The engine's offline warning, word for word (`service.rs`, OFFLINE_RISK_WARNING). */
export const OFFLINE_RISK_WARNING =
  "An offline share carries the secret inside the token. The viewer alone counts its uses, checks its PIN " +
  "and expiry, and learns of a revocation only when it next reaches the vault: on a compromised or cloned " +
  "viewer, use counts and revocation are best effort. Online shares keep the vault as the authority.";

// ── Commands ────────────────────────────────────────────────────────

export const tpEnableMount = () => invoke<void>("third_party_enable_mount");
export const tpListViewers = () => invoke<TpList<ViewerInfo>>("third_party_list_viewers");
export const tpReadViewer = (name: string) => invoke<TpResponse<Viewer>>("third_party_read_viewer", { name });
export const tpRegisterViewer = (name: string, keys: ViewerKeys) =>
  invoke<TpResponse<Viewer>>("third_party_register_viewer", { name, keys: cleanKeys(keys) });
export const tpRotateViewer = (name: string, keys: ViewerKeys) =>
  invoke<TpResponse<Viewer>>("third_party_rotate_viewer", { name, keys: cleanKeys(keys) });
export const tpDisableViewer = (name: string) =>
  invoke<TpResponse<Viewer>>("third_party_disable_viewer", { name });
/** T615: allow or forbid offline grants; forbidding revokes the viewer's live offline grants. */
export const tpSetViewerOffline = (name: string, allowed: boolean) =>
  invoke<TpResponse<Viewer>>("third_party_set_viewer_offline", { name, allowed });
export const tpSigningKey = () => invoke<TpResponse<SigningKey>>("third_party_signing_key");
export const tpListGrants = () => invoke<TpList<GrantInfo>>("third_party_list_grants");
export const tpReadGrant = (id: string) => invoke<TpResponse<Grant>>("third_party_read_grant", { id });
export const tpRevokeGrant = (id: string) => invoke<TpResponse<Grant>>("third_party_revoke_grant", { id });

/** Exactly the fields the command accepts (it refuses unknown ones). */
export function tpCreateGrant(req: NewGrantRequest) {
  const request = {
    viewer: req.viewer,
    item_path: req.item_path,
    kind: req.kind,
    field: req.kind === "static" && req.field ? req.field : null,
    version: req.kind === "static" && req.version ? req.version : null,
    max_uses: req.max_uses,
    ttl: req.ttl,
    acknowledge_static_risk: req.kind === "static" && req.acknowledge_static_risk,
    label: req.label?.trim() || null,
    claim_code: req.claim_code ? req.claim_code : null,
    mode: req.mode === "offline" ? "offline" : "online",
    acknowledge_offline_risk: req.mode === "offline" && req.acknowledge_offline_risk === true,
  };
  return invoke<TpResponse<CreatedGrant>>("third_party_create_grant", { request });
}

function cleanKeys(keys: ViewerKeys): ViewerKeys {
  return {
    kem_public_key: keys.kem_public_key.trim(),
    dsa_public_key: keys.dsa_public_key.trim(),
    fingerprint: keys.fingerprint.trim(),
  };
}

// ── Helpers ─────────────────────────────────────────────────────────

/** No `third-party` mount (embedded: "Router mount not found."; remote: 404). */
export function isThirdPartyNotMounted(e: unknown): boolean {
  return /mount not found|no handler for route/i.test(extractError(e));
}

export type TtlUnit = "minutes" | "hours" | "days";
const UNIT_SECS: Record<TtlUnit, number> = { minutes: 60, hours: 3_600, days: 86_400 };

export function ttlSeconds(amount: number, unit: TtlUnit): number {
  return Math.round(amount * UNIT_SECS[unit]);
}

export interface ShareFormInput {
  viewer: string;
  itemPath: string;
  kind: GrantKind;
  maxUses: number;
  ttlSecs: number;
  acknowledged: boolean;
  label: string;
  claimCode: string;
  version?: number | null;
  /** Online when absent. */
  mode?: GrantMode;
  acknowledgedOffline?: boolean;
}

/** Everything the engine would refuse, said before the request is sent. */
export function shareFormProblems(f: ShareFormInput): string[] {
  const out: string[] = [];
  if (!f.viewer) out.push("Pick a Share Viewer.");
  if (!f.itemPath) out.push(f.kind === "dynamic" ? "Pick a dynamic-secrets role." : "No secret to share.");
  if (!Number.isInteger(f.maxUses) || f.maxUses < MIN_USES || f.maxUses > MAX_USES) {
    out.push(`Uses must be a whole number from ${MIN_USES} to ${MAX_USES}.`);
  }
  if (!Number.isFinite(f.ttlSecs) || f.ttlSecs < MIN_TTL_SECS || f.ttlSecs > MAX_TTL_SECS) {
    out.push("The share must last from 1 minute to 30 days.");
  }
  if (f.kind === "static" && !f.acknowledged) {
    out.push("Acknowledge that a static password stays valid after the share ends.");
  }
  if ([...f.label].length > MAX_LABEL_LEN) out.push(`The label is longer than ${MAX_LABEL_LEN} characters.`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(f.label)) out.push("The label must not contain control characters.");
  const code = [...f.claimCode].length;
  if (code > 0 && (code < MIN_CLAIM_CODE_LEN || code > MAX_CLAIM_CODE_LEN)) {
    out.push(`A claim code is ${MIN_CLAIM_CODE_LEN} to ${MAX_CLAIM_CODE_LEN} characters.`);
  }
  if (f.version !== undefined && f.version !== null && (!Number.isInteger(f.version) || f.version < 1)) {
    out.push("A version starts at 1; leave it empty for the current one.");
  }
  if (f.mode === "offline") {
    if (f.kind !== "static") out.push("An offline share carries a static secret; a dynamic share is always online.");
    if (code > 0) out.push("An offline share takes no claim code: the vault never sees it activated.");
    if (!f.acknowledgedOffline) {
      out.push("Acknowledge that the viewer alone enforces an offline share's uses and revocation.");
    }
  }
  return out;
}

/**
 * The viewer's public address as the base of a share link: `https` only (the
 * viewer refuses to run without TLS), no query or fragment, no trailing slash.
 */
export function normalizeViewerAddress(raw: string): { ok: true; base: string } | { ok: false; reason: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, reason: "empty" };
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Not a URL. Use the address recipients open, e.g. https://share.example.com." };
  }
  if (url.protocol !== "https:") return { ok: false, reason: "The Share Viewer is served over https only." };
  if (url.username || url.password) return { ok: false, reason: "The address must not carry credentials." };
  if (url.search || url.hash || trimmed.includes("#") || trimmed.includes("?")) {
    return { ok: false, reason: "The address must not carry a query or a fragment." };
  }
  const path = url.pathname.replace(/\/+$/, "").replace(/\/s$/, "");
  return { ok: true, base: `${url.origin}${path}` };
}

/** `https://viewer/s#<token>`: the token in the fragment, which browsers never send. */
export function buildShareLink(viewerAddress: string, token: string): string | null {
  const addr = normalizeViewerAddress(viewerAddress);
  if (!addr.ok || !token) return null;
  return `${addr.base}/s#${token}`;
}

export function bvshareFileName(grantId: string): string {
  const short = grantId.replace(/[^0-9a-f]/gi, "").slice(0, 8) || "share";
  return `share-${short}.bvshare`;
}

/** Save the token as a `.bvshare` file (its text is the token). In memory only. */
export function downloadShareFile(token: string, grantId: string): void {
  const url = URL.createObjectURL(new Blob([token], { type: "application/octet-stream" }));
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = bvshareFileName(grantId);
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

const VIEWER_ADDRESS_KEY = "bv.thirdParty.viewerAddress.";

/** The address last used for a viewer on this computer (not a secret). */
export function recallViewerAddress(viewer: string): string {
  try {
    return localStorage.getItem(VIEWER_ADDRESS_KEY + viewer) ?? "";
  } catch {
    return "";
  }
}

export function rememberViewerAddress(viewer: string, address: string): void {
  const addr = normalizeViewerAddress(address);
  if (!addr.ok) return;
  try {
    localStorage.setItem(VIEWER_ADDRESS_KEY + viewer, addr.base);
  } catch {
    // Storage unavailable: the operator types it again next time.
  }
}

const TERMINAL: ReadonlySet<GrantState> = new Set(["exhausted", "expired", "revoked", "locked"]);

export function isTerminal(state: GrantState): boolean {
  return TERMINAL.has(state);
}

export function stateVariant(state: GrantState): "success" | "warning" | "error" | "info" | "neutral" {
  switch (state) {
    case "issued":
    case "released":
      return "info";
    case "activated":
    case "active":
      return "success";
    case "locked":
      return "error";
    case "revoked":
      return "warning";
    default:
      return "neutral";
  }
}

export interface GrantRow extends GrantInfo {
  id: string;
}

export type OwnerFilter = "mine" | "all";
export type StateFilter = "live" | "ended" | "all";

export function grantRows(list: TpList<GrantInfo>): GrantRow[] {
  return list.keys
    .filter((id) => list.key_info[id] !== undefined)
    .map((id) => ({ id, ...list.key_info[id] }))
    .sort((a, b) => (b.created_at ?? 0) - (a.created_at ?? 0) || b.not_after - a.not_after);
}

/** `mine` keeps the grants the caller created (by entity id). */
export function filterGrants(rows: GrantRow[], owner: OwnerFilter, state: StateFilter, entityId: string): GrantRow[] {
  return rows.filter((r) => {
    if (owner === "mine" && (!entityId || r.created_by !== entityId)) return false;
    if (state === "live") return !isTerminal(r.state);
    if (state === "ended") return isTerminal(r.state);
    return true;
  });
}

const GRANT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** `?grant=<id>` from a notification's link; anything but a grant id is ignored. */
export function grantIdFromSearch(search: string): string | null {
  const id = new URLSearchParams(search).get("grant");
  return id && GRANT_ID.test(id) ? id : null;
}

/** A Unix-seconds timestamp for display. */
export function formatUnix(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || secs <= 0) return "—";
  const d = new Date(secs * 1000);
  return Number.isNaN(d.getTime()) ? String(secs) : d.toLocaleString();
}

/** "in 3h 20m", "in 2d 4h", "ended". */
export function formatRemaining(notAfter: number, nowMs: number = Date.now()): string {
  const left = Math.floor(notAfter - nowMs / 1000);
  if (left <= 0) return "ended";
  const d = Math.floor(left / 86_400);
  const h = Math.floor((left % 86_400) / 3_600);
  const m = Math.floor((left % 3_600) / 60);
  if (d > 0) return `in ${d}d ${h}h`;
  if (h > 0) return `in ${h}h ${m}m`;
  return `in ${Math.max(m, 1)}m`;
}

/** A dynamic-secrets role's credential path, `<mount>/creds/<role>`. */
export function roleCredsPath(mount: string, role: string): string {
  return `${mount.replace(/^\/+|\/+$/g, "")}/creds/${role}`;
}

/** `viewer-public.json` as the viewer writes it, pasted whole; `null` when it is not that. */
export function parseViewerPublicJson(text: string): ViewerKeys | null {
  try {
    const v = JSON.parse(text);
    if (
      v &&
      typeof v === "object" &&
      typeof v.kem_public_key === "string" &&
      typeof v.dsa_public_key === "string" &&
      typeof v.fingerprint === "string"
    ) {
      return { kem_public_key: v.kem_public_key, dsa_public_key: v.dsa_public_key, fingerprint: v.fingerprint };
    }
  } catch {
    // Not JSON: the operator fills the fields one by one.
  }
  return null;
}
