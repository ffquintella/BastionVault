/** Third Party Sharing helpers (T614): form bounds, link, file name, filters. */
import { describe, it, expect, beforeEach } from "vitest";
import * as tp from "./thirdParty";

const OK: tp.ShareFormInput = {
  viewer: "partners",
  itemPath: "secret/team/db",
  kind: "static",
  maxUses: 1,
  ttlSecs: 86_400,
  acknowledged: true,
  label: "",
  claimCode: "",
};

describe("shareFormProblems", () => {
  it("accepts the defaults", () => {
    expect(tp.shareFormProblems(OK)).toEqual([]);
  });

  it("refuses a static share without the acknowledgement, not a dynamic one", () => {
    expect(tp.shareFormProblems({ ...OK, acknowledged: false })).toEqual([
      "Acknowledge that a static password stays valid after the share ends.",
    ]);
    expect(tp.shareFormProblems({ ...OK, kind: "dynamic", acknowledged: false })).toEqual([]);
  });

  it("holds the engine's bounds on uses, lifetime, label and claim code", () => {
    expect(tp.shareFormProblems({ ...OK, maxUses: 0 })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, maxUses: 101 })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, maxUses: 1.5 })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, maxUses: 100 })).toEqual([]);
    expect(tp.shareFormProblems({ ...OK, ttlSecs: 59 })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, ttlSecs: tp.ttlSeconds(31, "days") })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, ttlSecs: tp.ttlSeconds(30, "days") })).toEqual([]);
    expect(tp.shareFormProblems({ ...OK, label: "x".repeat(129) })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, label: "a\nb" })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, claimCode: "12345" })).toHaveLength(1);
    expect(tp.shareFormProblems({ ...OK, claimCode: "123456" })).toEqual([]);
    expect(tp.shareFormProblems({ ...OK, version: 0 })).toHaveLength(1);
  });

  it("names a missing viewer and a missing role", () => {
    expect(tp.shareFormProblems({ ...OK, viewer: "" })).toEqual(["Pick a Share Viewer."]);
    expect(tp.shareFormProblems({ ...OK, kind: "dynamic", itemPath: "" })).toEqual([
      "Pick a dynamic-secrets role.",
    ]);
  });
});

describe("offline shares (T615)", () => {
  const OFFLINE: tp.ShareFormInput = { ...OK, mode: "offline", acknowledgedOffline: true };

  it("needs a static secret, its own acknowledgement and no claim code", () => {
    expect(tp.shareFormProblems(OFFLINE)).toEqual([]);
    expect(tp.shareFormProblems({ ...OFFLINE, acknowledgedOffline: false })).toEqual([
      "Acknowledge that the viewer alone enforces an offline share's uses and revocation.",
    ]);
    expect(tp.shareFormProblems({ ...OFFLINE, kind: "dynamic" })).toEqual([
      "An offline share carries a static secret; a dynamic share is always online.",
    ]);
    expect(tp.shareFormProblems({ ...OFFLINE, claimCode: "123456" })).toEqual([
      "An offline share takes no claim code: the vault never sees it activated.",
    ]);
    expect(tp.shareFormProblems({ ...OFFLINE, acknowledged: false })).toHaveLength(1);
    // Online needs none of it.
    expect(tp.shareFormProblems({ ...OK, acknowledgedOffline: false })).toEqual([]);
  });

  it("treats a released grant as live", () => {
    expect(tp.isTerminal("released")).toBe(false);
    expect(tp.stateVariant("released")).toBe("info");
    const rows = tp.grantRows({
      keys: ["a"],
      key_info: { a: { viewer: "v", kind: "static", mode: "offline", state: "released", uses: null, max_uses: 2, not_after: 9, label: "" } },
    });
    expect(tp.filterGrants(rows, "all", "live", "")).toHaveLength(1);
  });

  it("carries the engine's warning word for word", () => {
    expect(tp.OFFLINE_RISK_WARNING).toContain("on a compromised or cloned viewer, use counts and revocation are best effort");
  });
});

describe("share link", () => {
  it("puts the token in the fragment of an https address", () => {
    expect(tp.buildShareLink("https://share.example.com/", "tok")).toBe("https://share.example.com/s#tok");
    expect(tp.buildShareLink("https://share.example.com/s", "tok")).toBe("https://share.example.com/s#tok");
    expect(tp.buildShareLink("https://example.com/viewer/", "tok")).toBe("https://example.com/viewer/s#tok");
  });

  it("refuses plain http, credentials, queries and fragments", () => {
    expect(tp.buildShareLink("http://share.example.com", "tok")).toBeNull();
    expect(tp.buildShareLink("https://u:p@share.example.com", "tok")).toBeNull();
    expect(tp.buildShareLink("https://share.example.com/?a=1", "tok")).toBeNull();
    expect(tp.buildShareLink("https://share.example.com/#x", "tok")).toBeNull();
    expect(tp.buildShareLink("", "tok")).toBeNull();
  });

  it("names the file after the grant, never the token", () => {
    expect(tp.bvshareFileName("0b6f6a1e-1111-4222-8333-944444444444")).toBe("share-0b6f6a1e.bvshare");
  });
});

describe("viewer address memory", () => {
  beforeEach(() => localStorage.clear());

  it("keeps only a valid, normalised address", () => {
    tp.rememberViewerAddress("partners", "https://share.example.com/s/");
    expect(tp.recallViewerAddress("partners")).toBe("https://share.example.com");
    tp.rememberViewerAddress("other", "http://insecure.example.com");
    expect(tp.recallViewerAddress("other")).toBe("");
  });
});

describe("grant list", () => {
  const list: tp.TpList<tp.GrantInfo> = {
    keys: ["a", "b", "c"],
    key_info: {
      a: { viewer: "v", kind: "static", state: "active", uses: 0, max_uses: 1, not_after: 10, label: "", created_by: "me", created_at: 1 },
      b: { viewer: "v", kind: "dynamic", state: "exhausted", uses: 2, max_uses: 2, not_after: 10, label: "", created_by: "me", created_at: 3 },
      c: { viewer: "v", kind: "static", state: "issued", uses: 0, max_uses: 1, not_after: 10, label: "", created_by: "you", created_at: 2 },
    },
  };

  it("sorts newest first and filters by owner and state", () => {
    const rows = tp.grantRows(list);
    expect(rows.map((r) => r.id)).toEqual(["b", "c", "a"]);
    expect(tp.filterGrants(rows, "mine", "live", "me").map((r) => r.id)).toEqual(["a"]);
    expect(tp.filterGrants(rows, "mine", "ended", "me").map((r) => r.id)).toEqual(["b"]);
    expect(tp.filterGrants(rows, "all", "all", "me")).toHaveLength(3);
    expect(tp.filterGrants(rows, "mine", "all", "")).toEqual([]);
  });

  it("reads only a grant id from the notification link", () => {
    expect(tp.grantIdFromSearch("?grant=0b6f6a1e-1111-4222-8333-944444444444")).toBe(
      "0b6f6a1e-1111-4222-8333-944444444444",
    );
    expect(tp.grantIdFromSearch("?grant=../../sys")).toBeNull();
    expect(tp.grantIdFromSearch("")).toBeNull();
  });

  it("builds a role's credential path", () => {
    expect(tp.roleCredsPath("/db/", "ro")).toBe("db/creds/ro");
  });

  it("reads viewer-public.json and nothing else", () => {
    expect(tp.parseViewerPublicJson('{"fingerprint":"f","kem_public_key":"k","dsa_public_key":"d"}')).toEqual({
      fingerprint: "f",
      kem_public_key: "k",
      dsa_public_key: "d",
    });
    expect(tp.parseViewerPublicJson("not json")).toBeNull();
    expect(tp.parseViewerPublicJson('{"fingerprint":"f"}')).toBeNull();
  });
});
