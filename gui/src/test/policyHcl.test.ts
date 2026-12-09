import { describe, it, expect } from "vitest";
import {
  parsePolicyHcl,
  serializePolicyModel,
  lintPolicyModel,
  previewCapability,
  envRestrictionOf,
  withEnvRestriction,
  CAPABILITIES,
  ALL_CAPABILITIES,
  SHARE_CAPABILITIES,
  type PolicyBlock,
  type PolicyModel,
} from "../lib/policyHcl";

// A corpus of realistic policies, including stand-ins for the built-in
// `administrator`, `default`, and `totp-admin` documents the spec calls
// out for round-trip coverage.
const CORPUS: Record<string, string> = {
  administrator: `
# Full access — every path, every capability.
path "*" {
    capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
`,
  default: `
path "secret/data/*" {
    capabilities = ["read", "list"]
    scopes = ["owner", "shared"]
}
path "auth/token/lookup-self" {
    capabilities = ["read"]
}
path "cubbyhole/*" {
    capabilities = ["create", "read", "update", "delete", "list"]
}
`,
  "totp-admin": `
path "totp/keys/*" {
    capabilities = ["create", "read", "update", "delete", "list"]
}
path "totp/code/+" {
    capabilities = ["read"]
}
`,
  "with-everything": `
name = "kitchen-sink"
metadata {
    group_shared_resources = "true"
}
path "secret/data/team/+/config" {
    capabilities = ["read", "update"]
    min_wrapping_ttl = "1h"
    max_wrapping_ttl = "24h"
    required_parameters = ["env"]
    allowed_parameters = {
        "env" = ["prod", "stage"]
    }
    denied_parameters = {
        "force" = []
    }
    groups = ["sre"]
}
path "secret/data/locked/*" {
    capabilities = ["deny"]
}
`,
};

describe("policyHcl — parse / serialize round-trip", () => {
  for (const [name, hcl] of Object.entries(CORPUS)) {
    it(`is round-trip stable for "${name}"`, () => {
      const first = parsePolicyHcl(hcl);
      expect(first.ok).toBe(true);
      const serialized = serializePolicyModel(first.model);
      const second = parsePolicyHcl(serialized);
      expect(second.ok).toBe(true);
      // Parsing the serialized form yields a semantically identical model.
      expect(second.model).toEqual(first.model);
    });
  }

  it("preserves all rule fields through a round-trip", () => {
    const { model } = parsePolicyHcl(CORPUS["with-everything"]);
    const b = model.blocks.find((x) => x.path === "secret/data/team/+/config")!;
    expect(b.capabilities).toEqual(["read", "update"]);
    expect(b.minWrappingTtl).toBe("1h");
    expect(b.maxWrappingTtl).toBe("24h");
    expect(b.requiredParameters).toEqual(["env"]);
    expect(b.allowedParameters).toEqual({ env: ["prod", "stage"] });
    expect(b.deniedParameters).toEqual({ force: [] });
    expect(b.groups).toEqual(["sre"]);
    expect(model.name).toBe("kitchen-sink");
    expect(model.metadata).toEqual({ group_shared_resources: "true" });
  });

  it("tolerates `#` and `//` comments", () => {
    const r = parsePolicyHcl(`
      # leading comment
      path "secret/*" { // trailing comment
        capabilities = ["read"]
      }
    `);
    expect(r.ok).toBe(true);
    expect(r.model.blocks).toHaveLength(1);
  });
});

describe("policyHcl — parse errors", () => {
  it("reports a syntax error without throwing", () => {
    const r = parsePolicyHcl(`path "x" { capabilities = [`);
    expect(r.ok).toBe(false);
    expect(r.errors.length).toBeGreaterThan(0);
  });

  it("rejects the forbidden `+*` wildcard combination", () => {
    const r = parsePolicyHcl(`path "secret/+*" { capabilities = ["read"] }`);
    expect(r.ok).toBe(false);
    expect(r.errors[0].message).toMatch(/\+\*/);
  });
});

describe("policyHcl — lint", () => {
  it("flags an unknown capability as an error", () => {
    const { model } = parsePolicyHcl(`path "x" { capabilities = ["reed"] }`);
    const findings = lintPolicyModel(model);
    expect(findings.some((f) => f.severity === "error" && /unknown capability/.test(f.message))).toBe(true);
  });

  it("warns on an empty capability list", () => {
    const { model } = parsePolicyHcl(`path "x" { capabilities = [] }`);
    const findings = lintPolicyModel(model);
    expect(findings.some((f) => f.severity === "warning" && /grants nothing/.test(f.message))).toBe(true);
  });

  it("warns when deny is combined with other capabilities", () => {
    const { model } = parsePolicyHcl(`path "x" { capabilities = ["deny", "read"] }`);
    const findings = lintPolicyModel(model);
    expect(findings.some((f) => /deny overrides/.test(f.message))).toBe(true);
  });

  it("warns on an overly broad `*` grant", () => {
    const { model } = parsePolicyHcl(`path "*" { capabilities = ["read"] }`);
    const findings = lintPolicyModel(model);
    expect(findings.some((f) => /every path/.test(f.message))).toBe(true);
  });

  it("flags an invalid TTL format", () => {
    const { model } = parsePolicyHcl(`path "x" { capabilities = ["read"] max_wrapping_ttl = "soon" }`);
    const findings = lintPolicyModel(model);
    expect(findings.some((f) => f.severity === "error" && /max_wrapping_ttl/.test(f.message))).toBe(true);
  });

  it("accepts valid TTL formats", () => {
    const { model } = parsePolicyHcl(`path "x" { capabilities = ["read"] min_wrapping_ttl = "1h" max_wrapping_ttl = "30m" }`);
    expect(lintPolicyModel(model).some((f) => /ttl/.test(f.message))).toBe(false);
  });
});

describe("policyHcl — preview matcher precedence", () => {
  const model: PolicyModel = parsePolicyHcl(`
    path "secret/data/exact" { capabilities = ["read"] }
    path "secret/data/team/*" { capabilities = ["read", "create"] }
    path "secret/data/team/+/config" { capabilities = ["update"] }
    path "secret/data/locked/*" { capabilities = ["deny"] }
  `).model;

  it("matches an exact rule", () => {
    const v = previewCapability(model, "secret/data/exact", "read");
    expect(v.allowed).toBe(true);
    expect(v.matchKind).toBe("exact");
    expect(v.matchedPath).toBe("secret/data/exact");
  });

  it("denies a capability the exact rule does not grant", () => {
    expect(previewCapability(model, "secret/data/exact", "delete").allowed).toBe(false);
  });

  it("matches a prefix rule", () => {
    const v = previewCapability(model, "secret/data/team/anything", "create");
    expect(v.allowed).toBe(true);
    expect(v.matchKind).toBe("prefix");
  });

  it("matches a segment-wildcard rule", () => {
    const v = previewCapability(model, "secret/data/team/alpha/config", "update");
    expect(v.allowed).toBe(true);
    expect(v.matchKind).toBe("segment_wildcard");
  });

  it("honors explicit deny", () => {
    const v = previewCapability(model, "secret/data/locked/thing", "read");
    expect(v.allowed).toBe(false);
    expect(v.deniedByDeny).toBe(true);
  });

  it("returns none when nothing matches", () => {
    const v = previewCapability(model, "nowhere", "read");
    expect(v.matchKind).toBe("none");
    expect(v.matchedPath).toBeNull();
  });

  it("marks every verdict as a non-authoritative preview", () => {
    expect(previewCapability(model, "secret/data/exact", "read").preview).toBe(true);
  });
});

describe("policyHcl — multi-policy preview", () => {
  // An "administrator"-shaped draft: everything, everywhere.
  const admin = parsePolicyHcl(`
    name = "administrator"
    path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
  `).model;

  // The narrow rules `default` carries on every token, plus one that is
  // scope-gated (which the backend layers additively and never lets narrow).
  const dflt = parsePolicyHcl(`
    name = "default"
    path "sys/capabilities-self" { capabilities = ["update"] }
    path "rustion/targets/+" { capabilities = ["read"] }
    path "secret/*" {
      capabilities = ["read", "list", "update"]
      scopes = ["shared"]
    }
  `).model;

  it("shows a narrow attached rule replacing a broad one", () => {
    const solo = previewCapability(admin, "rustion/targets/abc", "delete");
    expect(solo.allowed).toBe(true);

    const v = previewCapability(admin, "rustion/targets/abc", "delete", [dflt]);
    expect(v.allowed).toBe(false);
    expect(v.draftOnlyAllowed).toBe(true);
    expect(v.matchKind).toBe("segment_wildcard");
    expect(v.matchedPath).toBe("rustion/targets/+");
    expect(v.grantingPolicies).toEqual(["default"]);
  });

  it("shows the same narrowing through an exact rule", () => {
    const v = previewCapability(admin, "sys/capabilities-self", "read", [dflt]);
    expect(v.allowed).toBe(false);
    expect(v.draftOnlyAllowed).toBe(true);
    expect(v.matchKind).toBe("exact");
    expect(v.grantingPolicies).toEqual(["default"]);
  });

  it("unions rules whose path string is identical", () => {
    const restating = parsePolicyHcl(`
      name = "administrator"
      path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
      path "rustion/targets/+" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
    `).model;
    const v = previewCapability(restating, "rustion/targets/abc", "delete", [dflt]);
    expect(v.allowed).toBe(true);
    expect(v.matchedPath).toBe("rustion/targets/+");
    expect([...v.grantingPolicies].sort()).toEqual(["administrator", "default"]);
  });

  it("ignores group- and scope-gated attached rules", () => {
    // `default`'s `secret/*` is scope-gated, so it must not out-specify
    // `path "*"` — the backend stores it unmerged and layers it additively.
    const v = previewCapability(admin, "secret/data/anything", "delete", [dflt]);
    expect(v.allowed).toBe(true);
    expect(v.grantingPolicies).toEqual(["administrator"]);
  });

  it("reports draftOnlyAllowed for the single-policy case too", () => {
    const v = previewCapability(admin, "rustion/targets/abc", "delete");
    expect(v.draftOnlyAllowed).toBe(true);
    expect(v.grantingPolicies).toEqual(["administrator"]);
  });
});

describe("policyHcl — capability set", () => {
  it("matches the backend's ten capabilities", () => {
    expect([...CAPABILITIES].sort()).toEqual(
      ["connect", "create", "delete", "deny", "list", "patch", "read", "root", "sudo", "update"].sort(),
    );
  });
});

describe("policyHcl — sharing capabilities (T588)", () => {
  const lint = (hcl: string) => lintPolicyModel(parsePolicyHcl(hcl).model);

  it("accepts share and unsharable, last in the server's canonical order", () => {
    expect([...SHARE_CAPABILITIES]).toEqual(["share", "unsharable"]);
    expect(ALL_CAPABILITIES.slice(-2)).toEqual(["share", "unsharable"]);
    const findings = lint(`path "secret/data/team/*" { capabilities = ["read", "share"] }`);
    expect(findings.some((f) => /unknown capability/.test(f.message))).toBe(false);
    expect(lint(`path "x" { capabilities = ["shared"] }`).some((f) => /unknown capability "shared"/.test(f.message))).toBe(
      true,
    );
  });

  it("round-trips through HCL", () => {
    const hcl = `path "secret/data/hr/*" {\n  capabilities = ["read", "unsharable"]\n}\n`;
    const { model } = parsePolicyHcl(hcl);
    expect(model.blocks[0].capabilities).toEqual(["read", "unsharable"]);
    expect(parsePolicyHcl(serializePolicyModel(model)).model).toEqual(model);
  });

  it("warns that unsharable overrides share on one rule, and an unsharable-only `*` grants nothing", () => {
    expect(lint(`path "a/*" { capabilities = ["share", "unsharable"] }`).some((f) => /unsharable overrides share/.test(f.message))).toBe(true);
    expect(lint(`path "a/*" { capabilities = ["share"] }`).some((f) => /unsharable overrides/.test(f.message))).toBe(false);
    expect(lint(`path "*" { capabilities = ["unsharable"] }`).some((f) => /every path/.test(f.message))).toBe(false);
  });

  it("previews unsharable winning over share wherever it matches, without hiding a broader grant", () => {
    const { model } = parsePolicyHcl(`
      path "secret/*" { capabilities = ["read", "share"] }
      path "secret/data/hr/*" { capabilities = ["unsharable"] }
    `);
    expect(previewCapability(model, "secret/data/team/x", "share").allowed).toBe(true);
    expect(previewCapability(model, "secret/data/hr/x", "share").allowed).toBe(false);
    expect(previewCapability(model, "secret/data/hr/x", "unsharable").allowed).toBe(true);
    expect(previewCapability(model, "secret/data/team/x", "unsharable").allowed).toBe(false);
    // The lock is not the winning rule: `read` still holds under it.
    const read = previewCapability(model, "secret/data/hr/x", "read");
    expect(read.allowed).toBe(true);
    expect(read.matchedPath).toBe("secret/*");
  });

  it("previews share alone as no read", () => {
    const { model } = parsePolicyHcl(`path "secret/data/team/*" { capabilities = ["share"] }`);
    expect(previewCapability(model, "secret/data/team/x", "share").allowed).toBe(true);
    expect(previewCapability(model, "secret/data/team/x", "read").allowed).toBe(false);
  });
});

describe("policyHcl — environment restriction", () => {
  const base: PolicyBlock = { path: "secret/data/apps/netrisk/*", capabilities: ["read", "list"] };

  it("requires env and constrains its values, leaving other params open", () => {
    const patch = withEnvRestriction(base, ["prod", "staging"]);
    expect(patch.requiredParameters).toEqual(["env"]);
    expect(patch.allowedParameters).toEqual({ env: ["prod", "staging"], "*": [] });
  });

  it("round-trips through HCL", () => {
    const block = { ...base, ...withEnvRestriction(base, ["prod"]) };
    const hcl = serializePolicyModel({ blocks: [block] });
    expect(hcl).toContain('required_parameters = ["env"]');
    expect(hcl).toContain('"env" = ["prod"]');
    const { model } = parsePolicyHcl(hcl);
    const rt = model.blocks[0];
    expect(envRestrictionOf(rt)).toEqual(["prod"]);
    expect(rt.requiredParameters).toContain("env");
    expect(rt.allowedParameters?.["*"]).toEqual([]);
  });

  it("clearing removes the env constraint and the allow-all sentinel", () => {
    const restricted = { ...base, ...withEnvRestriction(base, ["prod"]) };
    const cleared = { ...restricted, ...withEnvRestriction(restricted, []) };
    expect(cleared.allowedParameters).toBeUndefined();
    expect(cleared.requiredParameters).toBeUndefined();
    expect(envRestrictionOf(cleared)).toEqual([]);
  });

  it("preserves a pre-existing required parameter when clearing env", () => {
    const seeded: PolicyBlock = { ...base, requiredParameters: ["region"] };
    const restricted = { ...seeded, ...withEnvRestriction(seeded, ["prod"]) };
    expect(restricted.requiredParameters?.sort()).toEqual(["env", "region"]);
    const cleared = { ...restricted, ...withEnvRestriction(restricted, []) };
    expect(cleared.requiredParameters).toEqual(["region"]);
  });
});
