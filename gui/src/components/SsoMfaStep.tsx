import { useState } from "react";
import { Button, Input } from "./ui";
import * as api from "../lib/api";
import { extractError } from "../lib/error";

/**
 * The second step of an SSO sign-in the vault held for its second factor
 * (T590): a TOTP code and/or "Use security key", or, for a user who must use
 * MFA and has nothing enrolled, registering a security key first. The vault
 * issues no token until a factor is verified; `onDone` receives that token.
 */
export function SsoMfaStep({
  challenge,
  onDone,
  onCancel,
}: {
  challenge: api.SsoMfaChallenge;
  onDone: (token: string, policies: string[]) => Promise<void> | void;
  onCancel: () => void;
}) {
  const [factors, setFactors] = useState<string[]>(challenge.factors);
  const [needsEnrollment, setNeedsEnrollment] = useState(challenge.needsEnrollment);
  const [code, setCode] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState<"totp" | "fido2" | "enroll" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run(kind: "totp" | "fido2" | "enroll", step: () => Promise<void>) {
    setBusy(kind);
    setError(null);
    try {
      await step();
    } catch (e) {
      setError(extractError(e));
    } finally {
      setBusy(null);
    }
  }

  const verifyTotp = (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim()) return;
    void run("totp", async () => {
      const r = await api.ssoMfaTotp(challenge.mount, challenge.mfaToken, code.trim());
      setCode("");
      await onDone(r.token, r.policies);
    });
  };

  const useKey = () =>
    run("fido2", async () => {
      const r = await api.ssoMfaFido2(challenge.mount, challenge.mfaToken);
      await onDone(r.token, r.policies);
    });

  const enroll = () =>
    run("enroll", async () => {
      const r = await api.ssoMfaEnroll(challenge.mount, challenge.mfaToken, label.trim());
      setNeedsEnrollment(r.needsEnrollment);
      setFactors(r.factors);
    });

  return (
    <div className="space-y-4" data-testid="sso-mfa-step">
      <div>
        <h2 className="text-base font-semibold">Second factor required</h2>
        <p className="text-sm text-[var(--color-text-muted)] min-w-0 truncate">
          Signed in{challenge.username ? ` as ${challenge.username}` : ""} with your identity provider. Finish
          with a second factor to get your session.
        </p>
      </div>

      {needsEnrollment ? (
        <div className="space-y-3">
          <p className="text-sm">
            Your account requires a second factor and has none yet. Register a security key now; you will
            then use it to finish signing in.
          </p>
          <Input
            label="Key name"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="e.g. YubiKey"
            maxLength={64}
          />
          <Button onClick={enroll} loading={busy === "enroll"} disabled={busy !== null}>
            Register security key
          </Button>
        </div>
      ) : (
        <>
          {factors.includes("fido2") && (
            <Button onClick={useKey} loading={busy === "fido2"} disabled={busy !== null} className="w-full">
              Use security key
            </Button>
          )}
          {factors.includes("totp") && (
            <form onSubmit={verifyTotp} className="space-y-3">
              <Input
                label="Authenticator code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="123456"
                maxLength={10}
              />
              <Button type="submit" loading={busy === "totp"} disabled={busy !== null || !code.trim()}>
                Verify code
              </Button>
            </form>
          )}
          {factors.length === 0 && (
            <p className="text-sm text-[var(--color-danger)]">
              No second factor can be used for this sign-in. Contact an administrator.
            </p>
          )}
        </>
      )}

      {error && <p className="text-sm text-[var(--color-danger)]">{error}</p>}

      <Button variant="ghost" onClick={onCancel} disabled={busy !== null}>
        Cancel sign-in
      </Button>
    </div>
  );
}
