/**
 * Client-side HCL ⇄ block-model tooling for the graphical policy builder.
 *
 * This module is the *non-authoritative* half of the hybrid evaluation
 * engine described in `features/policy-builder-validator.md`. It gives the
 * builder instant, offline feedback while typing:
 *
 *   - {@link parsePolicyHcl}  — tokenize policy HCL into a block model.
 *   - {@link serializePolicyModel} — render a block model back to HCL.
 *   - {@link lintPolicyModel} — capability / glob / TTL lint.
 *   - {@link previewCapability} — a lightweight allow/deny preview that
 *     mirrors the backend's exact > prefix > segment precedence, across the
 *     draft plus any policies a token carries alongside it.
 *
 * The authoritative verdict always comes from the backend dry-run
 * (`policyTest` in `api.ts`); the preview here is explicitly labelled
 * non-authoritative in the UI and must never gate a save on its own.
 *
 * The parser handles the subset of HCL that ACL policies use: a top-level
 * `name`, an optional `metadata { ... }` block, and `path "..." { ... }`
 * blocks. It is intentionally small and dependency-free — no Monaco /
 * CodeMirror, no HCL library.
 */

import type { PolicyTestCase } from "./types";
import { SQL_CAPABILITIES, SQL_PARAMETERS_NOTE, isSqlCapability, namesSql } from "./sqlPrivileges";

/** The ten ACL capabilities recognized by the backend `Capability` enum. */
export const CAPABILITIES = [
  "deny",
  "create",
  "read",
  "update",
  "delete",
  "list",
  "patch",
  "sudo",
  "connect",
  "root",
] as const;

export type Capability = (typeof CAPABILITIES)[number];

/**
 * The sharing capability (T588, features/per-user-scoping.md §5): `share`
 * lets a caller manage the shares of objects it does not own under the rule's
 * path. It grants no read or write. Whether an item may be shared at all is no
 * longer a capability: it is set by sharing rules and per-item locks (T591,
 * features/sharing-rules.md).
 */
export const SHARE_CAPABILITIES = ["share"] as const;

/**
 * Capabilities the server no longer accepts in a policy write. A stored policy
 * naming one still loads (the server drops the word), so the parser reads it
 * and the lint reports it as an error rather than "unknown capability".
 */
export const RETIRED_CAPABILITIES = ["unsharable"] as const;

function isRetiredCapability(c: string): boolean {
  return (RETIRED_CAPABILITIES as readonly string[]).includes(c);
}

/**
 * Every capability the server parses, in its canonical order: the ten above,
 * the eleven `sql_*` ones (features/sql-browser.md §3.1) and `share`.
 * `CAPABILITIES` stays the ten generic chips; the others have their own groups.
 */
export const ALL_CAPABILITIES: readonly string[] = [...CAPABILITIES, ...SQL_CAPABILITIES, ...SHARE_CAPABILITIES];

const CAPABILITY_SET = new Set<string>(ALL_CAPABILITIES);

/** One `path "..." { ... }` rule. */
export interface PolicyBlock {
  path: string;
  capabilities: string[];
  minWrappingTtl?: string;
  maxWrappingTtl?: string;
  requiredParameters?: string[];
  allowedParameters?: Record<string, string[]>;
  deniedParameters?: Record<string, string[]>;
  groups?: string[];
  scopes?: string[];
}

/** The environments a rule restricts access to (from `allowed_parameters.env`). */
export function envRestrictionOf(b: PolicyBlock): string[] {
  return b.allowedParameters?.env ?? [];
}

/**
 * Build the `allowed_parameters` / `required_parameters` patch that restricts a
 * rule to a set of environments. A non-empty list means: `env` is **required**
 * on every request and must be one of the listed values. The `"*" = []`
 * allow-all sentinel is added so every *other* parameter (write-body fields,
 * `version`, …) still passes — otherwise `allowed_parameters` would whitelist
 * `env` alone and reject normal reads/writes. Clearing the list removes the env
 * constraint (and the sentinel, when it was the only entry left).
 */
export function withEnvRestriction(b: PolicyBlock, envs: string[]): Partial<PolicyBlock> {
  const allowed: Record<string, string[]> = { ...(b.allowedParameters ?? {}) };
  const required = new Set(b.requiredParameters ?? []);
  if (envs.length) {
    allowed.env = envs;
    if (!("*" in allowed)) allowed["*"] = [];
    required.add("env");
  } else {
    delete allowed.env;
    required.delete("env");
    if (Object.keys(allowed).length === 1 && allowed["*"]?.length === 0) {
      delete allowed["*"];
    }
  }
  return {
    allowedParameters: Object.keys(allowed).length ? allowed : undefined,
    requiredParameters: required.size ? Array.from(required) : undefined,
  };
}

/** Parsed representation of a whole policy document. */
export interface PolicyModel {
  name?: string;
  metadata?: Record<string, string>;
  blocks: PolicyBlock[];
}

export interface ParseError {
  message: string;
  /** 1-based line number when known. */
  line?: number;
}

export interface ParseResult {
  ok: boolean;
  model: PolicyModel;
  errors: ParseError[];
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

type TokKind =
  | "ident"
  | "string"
  | "number"
  | "bool"
  | "lbrace"
  | "rbrace"
  | "lbracket"
  | "rbracket"
  | "equals"
  | "comma"
  | "eof";

interface Token {
  kind: TokKind;
  value: string;
  line: number;
}

class Tokenizer {
  private i = 0;
  private line = 1;
  constructor(private readonly src: string) {}

  private peekChar(): string {
    return this.src[this.i] ?? "";
  }

  private advance(): string {
    const c = this.src[this.i++];
    if (c === "\n") this.line++;
    return c ?? "";
  }

  private skipTrivia(): void {
    for (;;) {
      const c = this.peekChar();
      if (c === " " || c === "\t" || c === "\r" || c === "\n") {
        this.advance();
        continue;
      }
      // Line comments: `#...` and `//...`
      if (c === "#" || (c === "/" && this.src[this.i + 1] === "/")) {
        while (this.i < this.src.length && this.peekChar() !== "\n") this.advance();
        continue;
      }
      // Block comments: `/* ... */`
      if (c === "/" && this.src[this.i + 1] === "*") {
        this.advance();
        this.advance();
        while (this.i < this.src.length && !(this.peekChar() === "*" && this.src[this.i + 1] === "/")) {
          this.advance();
        }
        this.advance();
        this.advance();
        continue;
      }
      return;
    }
  }

  next(): Token {
    this.skipTrivia();
    const line = this.line;
    if (this.i >= this.src.length) return { kind: "eof", value: "", line };

    const c = this.peekChar();
    switch (c) {
      case "{":
        this.advance();
        return { kind: "lbrace", value: c, line };
      case "}":
        this.advance();
        return { kind: "rbrace", value: c, line };
      case "[":
        this.advance();
        return { kind: "lbracket", value: c, line };
      case "]":
        this.advance();
        return { kind: "rbracket", value: c, line };
      case "=":
        this.advance();
        return { kind: "equals", value: c, line };
      case ",":
        this.advance();
        return { kind: "comma", value: c, line };
      case '"':
        return this.readString(line);
    }

    if (c >= "0" && c <= "9") return this.readNumber(line);

    // Bare identifier (attribute keys, `true`/`false`).
    if (/[A-Za-z_]/.test(c)) {
      let s = "";
      while (this.i < this.src.length && /[A-Za-z0-9_.-]/.test(this.peekChar())) s += this.advance();
      if (s === "true" || s === "false") return { kind: "bool", value: s, line };
      return { kind: "ident", value: s, line };
    }

    throw new HclSyntaxError(`unexpected character '${c}'`, line);
  }

  private readString(line: number): Token {
    this.advance(); // opening quote
    let s = "";
    for (;;) {
      if (this.i >= this.src.length) throw new HclSyntaxError("unterminated string", line);
      const c = this.advance();
      if (c === '"') break;
      if (c === "\\") {
        const e = this.advance();
        switch (e) {
          case "n":
            s += "\n";
            break;
          case "t":
            s += "\t";
            break;
          case '"':
            s += '"';
            break;
          case "\\":
            s += "\\";
            break;
          default:
            s += e;
        }
        continue;
      }
      s += c;
    }
    return { kind: "string", value: s, line };
  }

  private readNumber(line: number): Token {
    let s = "";
    while (this.i < this.src.length && /[0-9.]/.test(this.peekChar())) s += this.advance();
    return { kind: "number", value: s, line };
  }
}

class HclSyntaxError extends Error {
  constructor(
    message: string,
    public readonly line?: number,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class Parser {
  private tok: Tokenizer;
  private lookahead: Token;
  constructor(src: string) {
    this.tok = new Tokenizer(src);
    this.lookahead = this.tok.next();
  }

  private peek(): Token {
    return this.lookahead;
  }

  private take(): Token {
    const t = this.lookahead;
    this.lookahead = this.tok.next();
    return t;
  }

  private expect(kind: TokKind): Token {
    const t = this.peek();
    if (t.kind !== kind) {
      throw new HclSyntaxError(`expected ${kind} but found '${t.value || t.kind}'`, t.line);
    }
    return this.take();
  }

  parse(): PolicyModel {
    const model: PolicyModel = { blocks: [] };
    for (;;) {
      const t = this.peek();
      if (t.kind === "eof") break;
      if (t.kind !== "ident") {
        throw new HclSyntaxError(`expected an attribute or block, found '${t.value || t.kind}'`, t.line);
      }
      // Block (`ident "label"? {`) vs attribute (`ident = value`).
      const ident = this.take();
      const nxt = this.peek();
      if (nxt.kind === "equals") {
        this.take();
        const value = this.parseValue();
        if (ident.value === "name" && typeof value === "string") model.name = value;
        // Other top-level scalar attributes are ignored (forward-compatible).
        continue;
      }
      if (ident.value === "path") {
        const label = this.expect("string").value;
        const body = this.parseBody();
        model.blocks.push(blockFromBody(label, body));
        continue;
      }
      if (ident.value === "metadata") {
        const body = this.parseBody();
        model.metadata = {};
        for (const [k, v] of Object.entries(body)) {
          model.metadata[k] = scalarToString(v);
        }
        continue;
      }
      // Unknown block: consume its body so parsing can continue.
      if (nxt.kind === "string") this.take();
      if (this.peek().kind === "lbrace") this.parseBody();
    }
    return model;
  }

  /** Parse a `{ key = value ... }` body into a plain object. */
  private parseBody(): Record<string, HclValue> {
    this.expect("lbrace");
    const obj: Record<string, HclValue> = {};
    for (;;) {
      const t = this.peek();
      if (t.kind === "rbrace") {
        this.take();
        break;
      }
      if (t.kind === "eof") throw new HclSyntaxError("unterminated block", t.line);
      // key (ident or string) = value
      const keyTok = this.take();
      if (keyTok.kind !== "ident" && keyTok.kind !== "string") {
        throw new HclSyntaxError(`expected attribute name, found '${keyTok.value || keyTok.kind}'`, keyTok.line);
      }
      this.expect("equals");
      obj[keyTok.value] = this.parseValue();
    }
    return obj;
  }

  private parseValue(): HclValue {
    const t = this.peek();
    switch (t.kind) {
      case "string":
        this.take();
        return t.value;
      case "number":
        this.take();
        return Number(t.value);
      case "bool":
        this.take();
        return t.value === "true";
      case "lbracket":
        return this.parseArray();
      case "lbrace":
        return this.parseBody();
      default:
        throw new HclSyntaxError(`expected a value, found '${t.value || t.kind}'`, t.line);
    }
  }

  private parseArray(): HclValue[] {
    this.expect("lbracket");
    const arr: HclValue[] = [];
    for (;;) {
      const t = this.peek();
      if (t.kind === "rbracket") {
        this.take();
        break;
      }
      arr.push(this.parseValue());
      if (this.peek().kind === "comma") this.take();
    }
    return arr;
  }
}

type HclScalar = string | number | boolean;
interface HclArray extends Array<HclValue> {}
interface HclObject {
  [key: string]: HclValue;
}
type HclValue = HclScalar | HclArray | HclObject;

function scalarToString(v: HclValue): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return "";
}

function asStringArray(v: HclValue | undefined): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) return [];
  return v.map(scalarToString);
}

function asParamMap(v: HclValue | undefined): Record<string, string[]> | undefined {
  if (v === undefined || typeof v !== "object" || Array.isArray(v)) return undefined;
  const out: Record<string, string[]> = {};
  for (const [k, val] of Object.entries(v)) {
    out[k] = Array.isArray(val) ? val.map(scalarToString) : [];
  }
  return out;
}

function ttlToString(v: HclValue | undefined): string | undefined {
  if (v === undefined) return undefined;
  if (typeof v === "number") return String(v);
  return scalarToString(v);
}

function blockFromBody(path: string, body: Record<string, HclValue>): PolicyBlock {
  const block: PolicyBlock = {
    path,
    capabilities: asStringArray(body["capabilities"]) ?? [],
  };
  const minTtl = ttlToString(body["min_wrapping_ttl"]);
  const maxTtl = ttlToString(body["max_wrapping_ttl"]);
  if (minTtl !== undefined && minTtl !== "" && minTtl !== "0") block.minWrappingTtl = minTtl;
  if (maxTtl !== undefined && maxTtl !== "" && maxTtl !== "0") block.maxWrappingTtl = maxTtl;
  const req = asStringArray(body["required_parameters"]);
  if (req && req.length) block.requiredParameters = req;
  const allowed = asParamMap(body["allowed_parameters"]);
  if (allowed && Object.keys(allowed).length) block.allowedParameters = allowed;
  const denied = asParamMap(body["denied_parameters"]);
  if (denied && Object.keys(denied).length) block.deniedParameters = denied;
  const groups = asStringArray(body["groups"]);
  if (groups && groups.length) block.groups = groups;
  const scopes = asStringArray(body["scopes"]);
  if (scopes && scopes.length) block.scopes = scopes;
  return block;
}

/**
 * Parse policy HCL into a block model. Never throws — a syntax error is
 * returned as `{ ok: false, errors }` so the caller can render it inline.
 */
export function parsePolicyHcl(hcl: string): ParseResult {
  try {
    const model = new Parser(hcl).parse();
    // The backend rejects the `+*` wildcard combo; surface it here too so
    // the client lint blocks save before a round-trip to the server.
    for (const b of model.blocks) {
      if (b.path.includes("+*")) {
        return {
          ok: false,
          model,
          errors: [{ message: `path "${b.path}": invalid use of wildcards ('+*' is forbidden)` }],
        };
      }
    }
    return { ok: true, model, errors: [] };
  } catch (e) {
    if (e instanceof HclSyntaxError) {
      return { ok: false, model: { blocks: [] }, errors: [{ message: e.message, line: e.line }] };
    }
    return { ok: false, model: { blocks: [] }, errors: [{ message: String(e) }] };
  }
}

// ---------------------------------------------------------------------------
// Serializer
// ---------------------------------------------------------------------------

function quote(s: string): string {
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function serializeStringArray(values: string[]): string {
  return `[${values.map(quote).join(", ")}]`;
}

function serializeParamMap(indent: string, map: Record<string, string[]>): string {
  const inner = indent + "  ";
  const lines = Object.entries(map).map(([k, vals]) => `${inner}${quote(k)} = ${serializeStringArray(vals)}`);
  return `{\n${lines.join("\n")}\n${indent}}`;
}

/**
 * Render a block model back to canonical HCL. The output re-parses to an
 * equivalent model (round-trip stable); it is not byte-for-byte identical
 * to arbitrary input (comments and formatting are not preserved).
 */
export function serializePolicyModel(model: PolicyModel): string {
  const out: string[] = [];
  if (model.name) out.push(`name = ${quote(model.name)}`);
  if (model.metadata && Object.keys(model.metadata).length) {
    out.push("metadata {");
    for (const [k, v] of Object.entries(model.metadata)) out.push(`  ${k} = ${quote(v)}`);
    out.push("}");
  }
  for (const b of model.blocks) {
    const lines: string[] = [`path ${quote(b.path)} {`];
    lines.push(`  capabilities = ${serializeStringArray(b.capabilities)}`);
    if (b.minWrappingTtl) lines.push(`  min_wrapping_ttl = ${quote(b.minWrappingTtl)}`);
    if (b.maxWrappingTtl) lines.push(`  max_wrapping_ttl = ${quote(b.maxWrappingTtl)}`);
    if (b.requiredParameters?.length) {
      lines.push(`  required_parameters = ${serializeStringArray(b.requiredParameters)}`);
    }
    if (b.allowedParameters && Object.keys(b.allowedParameters).length) {
      lines.push(`  allowed_parameters = ${serializeParamMap("  ", b.allowedParameters)}`);
    }
    if (b.deniedParameters && Object.keys(b.deniedParameters).length) {
      lines.push(`  denied_parameters = ${serializeParamMap("  ", b.deniedParameters)}`);
    }
    if (b.groups?.length) lines.push(`  groups = ${serializeStringArray(b.groups)}`);
    if (b.scopes?.length) lines.push(`  scopes = ${serializeStringArray(b.scopes)}`);
    lines.push("}");
    out.push(lines.join("\n"));
  }
  return out.join("\n\n") + (out.length ? "\n" : "");
}

// ---------------------------------------------------------------------------
// Lint
// ---------------------------------------------------------------------------

export type LintSeverity = "error" | "warning";

export interface LintFinding {
  severity: LintSeverity;
  message: string;
  /** The offending rule's path, when the finding is rule-scoped. */
  path?: string;
  /** Set on the SQL findings, so a caller can show them where they apply. */
  code?: "sql-parameters" | "sql-path" | "sql-no-server";
}

const TTL_RE = /^\d+(\.\d+)?\s*(ns|us|µs|ms|s|m|h|d)?$/;

/**
 * Lint a parsed policy for the documented error and warning classes.
 * Errors should block save; warnings are advisory. Authoritative parse
 * errors come from {@link parsePolicyHcl} / the backend — this operates on
 * an already-parsed model.
 */
/**
 * Mounts the request router never rewrites: they live only in the root mount
 * table and scope themselves by the `X-BastionVault-Namespace` header, so a
 * rule naming them is authored bare in every namespace. Kept in step with
 * `is_header_scoped_path` in `crates/bv-kernel/src/modules/namespace/router.rs`.
 */
const HEADER_SCOPED_PREFIXES = ["sys/", "auth/", "identity/", "rustion/", "notifications/"];

function isHeaderScopedPath(path: string): boolean {
  return HEADER_SCOPED_PREFIXES.some((p) => path.startsWith(p));
}

/**
 * @param activeNamespace The namespace the policy is being authored in
 *   (`""` for root). Supplied so the linter can catch rules that can never
 *   match: inside a namespace the router rewrites `secret/data/x` to
 *   `<ns>/secret/data/x` *before* the ACL sees it, so a rule written without
 *   the prefix is dead on arrival. That is the shape that produced a policy
 *   which linted clean, tested "allowed", and 403'd on every real request.
 */
export function lintPolicyModel(model: PolicyModel, activeNamespace = ""): LintFinding[] {
  const findings: LintFinding[] = [];
  const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
  for (const b of model.blocks) {
    const caps = b.capabilities ?? [];

    // Unreachable rule: authored inside a namespace without that namespace's
    // prefix (or with a different one). An error, not a warning — the rule
    // grants nothing at all, and the server refuses the write for the
    // cross-namespace case anyway (`refuse_cross_namespace_paths`).
    if (ns && b.path && !isHeaderScopedPath(b.path) && !b.path.startsWith(`${ns}/`) && b.path !== ns) {
      findings.push({
        severity: "error",
        message:
          `unreachable rule: inside namespace "${ns}" the request path is rewritten to ` +
          `"${ns}/${b.path}" before authorization, so this rule can never match. ` +
          `Write it as "${ns}/${b.path}".`,
        path: b.path,
      });
    }

    if (b.path.includes("+*")) {
      findings.push({ severity: "error", message: `'+*' is a forbidden wildcard combination`, path: b.path });
    }

    for (const c of caps) {
      if (isRetiredCapability(c)) {
        findings.push({
          severity: "error",
          message:
            `\`${c}\` is no longer a policy capability (T591): the server refuses a policy naming it. ` +
            `Whether an item may be shared is set by sharing rules (Admin → Sharing rules) and per-item locks; remove it.`,
          path: b.path,
        });
      } else if (!CAPABILITY_SET.has(c)) {
        findings.push({ severity: "error", message: `unknown capability "${c}"`, path: b.path });
      }
    }

    if (caps.length === 0) {
      findings.push({
        severity: "warning",
        message: "rule has no capabilities — it grants nothing",
        path: b.path,
      });
    }

    const hasDeny = caps.includes("deny");
    if (hasDeny && caps.length > 1) {
      findings.push({
        severity: "warning",
        message: "deny overrides all other capabilities on this rule; the rest are ignored",
        path: b.path,
      });
    }

    // A retired capability grants nothing, so it does not count.
    if (!hasDeny && (b.path === "*" || b.path === "") && caps.some((c) => !isRetiredCapability(c))) {
      findings.push({
        severity: "warning",
        message: "this rule grants access to every path — review carefully",
        path: b.path,
      });
    }

    for (const [label, ttl] of [
      ["min_wrapping_ttl", b.minWrappingTtl],
      ["max_wrapping_ttl", b.maxWrappingTtl],
    ] as const) {
      if (ttl && !TTL_RE.test(ttl.trim())) {
        findings.push({ severity: "error", message: `invalid ${label} format: "${ttl}"`, path: b.path });
      }
    }
  }
  findings.push(...lintSqlRules(model, ns));
  return findings;
}

/** Does the rule path `rulePath` cover the concrete request path `target`? */
function ruleMatchesPath(rulePath: string, target: string): boolean {
  const p = stripLeadingSlash(rulePath);
  const t = stripLeadingSlash(target);
  const { kind, base } = classifyPath(p);
  if (kind === "exact") return base === t;
  if (kind === "prefix") return t.startsWith(base);
  return segmentMatch(p, t);
}

/**
 * What a SQL rule can reach (features/sql-browser.md §3.2): whether its path
 * covers a server-level check (`…/sql/server`), an object check
 * (`…/sql/objects/<c>/<s>/<o>`), and which resource it names. Matches sample
 * check paths against the rule with the same precedence-free matcher the
 * preview uses, so `+` and `*` behave as the server's matcher does.
 */
function sqlRuleShape(path: string, nsPrefix: string) {
  const segs = stripLeadingSlash(path).split("/");
  const i = segs.findIndex((s, k) => s === "resources" && segs[k + 1] === "resources");
  const named = i >= 0 ? segs[i + 2] : undefined;
  const literal = named && !/[+*]/.test(named) ? named : null;
  const res = literal ?? "sample-db";
  const server = `${nsPrefix}resources/resources/${res}/sql/server`;
  const object = `${nsPrefix}resources/resources/${res}/sql/objects/c/s/o`;
  // A rule that names `…/sql/objects/…` is object-scoped whatever its tail
  // (`…/objects/def/netrisk/*` would not match the generic sample object).
  const namesObjects = i >= 0 && segs[i + 3] === "sql" && segs[i + 4] === "objects";
  return {
    literal,
    server,
    coversServer: ruleMatchesPath(path, server),
    coversObjects: namesObjects || ruleMatchesPath(path, object),
  };
}

/**
 * SQL-specific findings (features/sql-browser.md §3.2, §9.1):
 *
 *  - **error**: a `sql_*` capability beside `allowed_parameters`,
 *    `denied_parameters` or `required_parameters`; the server refuses it.
 *  - **warning**: the rule's path can never carry a SQL check.
 *  - **warning**: an object-scoped grant with no grant on `…/sql/server` in
 *    the policy, so the user cannot open a session.
 *
 * Non-authoritative, like the rest of this module; the server's answer wins.
 */
export function lintSqlRules(model: PolicyModel, activeNamespace = ""): LintFinding[] {
  const ns = activeNamespace.replace(/^\/+|\/+$/g, "");
  const nsPrefix = ns ? `${ns}/` : "";
  const sqlBlocks = model.blocks.filter((b) => namesSql(b.capabilities));
  const out: LintFinding[] = [];
  for (const b of sqlBlocks) {
    const names = (b.capabilities ?? []).filter(isSqlCapability).join(", ");
    const hasParams =
      (b.requiredParameters?.length ?? 0) > 0 ||
      Object.keys(b.allowedParameters ?? {}).length > 0 ||
      Object.keys(b.deniedParameters ?? {}).length > 0;
    if (hasParams) {
      out.push({ severity: "error", message: SQL_PARAMETERS_NOTE, path: b.path, code: "sql-parameters" });
    }
    if (b.capabilities.includes("deny")) continue;
    // Already reported as unreachable; a second finding would only repeat it.
    if (ns && !stripLeadingSlash(b.path).startsWith(nsPrefix)) continue;

    const shape = sqlRuleShape(b.path, nsPrefix);
    if (!shape.coversServer && !shape.coversObjects) {
      out.push({
        severity: "warning",
        message:
          `${names} can never be checked on this path: SQL capabilities are evaluated only on ` +
          `${nsPrefix}resources/resources/<resource>/sql/server and ` +
          `${nsPrefix}resources/resources/<resource>/sql/objects/<catalog>/<schema>/<object>. ` +
          `Write the rule as ${nsPrefix}resources/resources/<resource>/sql/*.`,
        path: b.path,
        code: "sql-path",
      });
      continue;
    }
    if (shape.coversObjects && !shape.coversServer) {
      const others = sqlBlocks.filter((o) => o !== b && !o.capabilities.includes("deny"));
      const hasServerGrant = shape.literal
        ? others.some((o) => ruleMatchesPath(o.path, shape.server))
        : others.some((o) => sqlRuleShape(o.path, nsPrefix).coversServer);
      if (!hasServerGrant) {
        out.push({
          severity: "warning",
          message:
            `object-scoped SQL grant without a grant on ${nsPrefix}resources/resources/${shape.literal ?? "<resource>"}/sql/server: ` +
            "the user cannot open a session or run SELECT now(). Add sql_select there, or write a resource-wide rule on …/sql/*.",
          path: b.path,
          code: "sql-no-server",
        });
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Non-authoritative preview matcher
// ---------------------------------------------------------------------------

export type MatchKind = "exact" | "prefix" | "segment_wildcard" | "none";

export interface PreviewVerdict {
  allowed: boolean;
  matchedPath: string | null;
  matchKind: MatchKind;
  deniedByDeny: boolean;
  /** Names of the models that contributed the matched rule, in evaluation
   *  order. Empty when nothing matched. A model with no `name` in its HCL
   *  gets a positional label (`policy-1`, …), since a policy's real name
   *  comes from its storage key, not the document. */
  grantingPolicies: string[];
  /** The verdict the first model would give alone. Disagreeing with
   *  `allowed` means an attached policy changed the answer. */
  draftOnlyAllowed: boolean;
  /** Always true — this verdict is a client-side preview, not authoritative. */
  preview: true;
}

interface ClassifiedRule {
  kind: MatchKind;
  /** path with a trailing `*` stripped (prefix rules). */
  base: string;
  /** The rule's path string, verbatim, as written in the HCL. */
  path: string;
  /** Capabilities, unioned across every model that wrote this exact path. */
  capabilities: string[];
  /** Which models wrote it, in evaluation order. */
  policies: string[];
}

function classifyPath(path: string): { kind: MatchKind; base: string } {
  const p = stripLeadingSlash(path);
  const hasSegment = p === "+" || p.includes("/+") || p.startsWith("+/");
  if (hasSegment) return { kind: "segment_wildcard", base: p };
  if (p.endsWith("*")) return { kind: "prefix", base: p.slice(0, -1) };
  return { kind: "exact", base: p };
}

/**
 * Flatten one or more policy models into the rule set the backend's
 * `ACL::new` would build, mirroring two of its properties exactly:
 *
 *  - **Rules with an identical path string merge**, unioning capabilities
 *    across policies (`Permissions::merge`). Rules with *different* path
 *    strings do not merge at all — they compete on precedence, and exactly
 *    one wins.
 *  - **Group- and scope-gated rules are excluded.** The backend stores them
 *    unmerged and layers them additively at authorize time, so they never
 *    out-specify an ungated rule. Including them here would invent
 *    narrowing that production does not do (`default`'s `secret/*` and
 *    `resources/*` are scope-gated for exactly this reason).
 */
function flattenRules(models: PolicyModel[]): ClassifiedRule[] {
  const byPath = new Map<string, ClassifiedRule>();
  models.forEach((model, i) => {
    const policyName = model.name?.trim() || `policy-${i + 1}`;
    for (const block of model.blocks) {
      if (block.groups?.length || block.scopes?.length) continue;
      // The server drops a retired capability from a stored policy, and a rule
      // that carried nothing else must not compete for precedence (it would
      // hide a broader rule's grants).
      const rawCaps = block.capabilities ?? [];
      const caps = rawCaps.filter((c) => !isRetiredCapability(c));
      if (rawCaps.length > 0 && caps.length === 0) continue;
      const existing = byPath.get(block.path);
      if (existing) {
        for (const c of caps) {
          if (!existing.capabilities.includes(c)) existing.capabilities.push(c);
        }
        if (!existing.policies.includes(policyName)) existing.policies.push(policyName);
        continue;
      }
      const { kind, base } = classifyPath(block.path);
      byPath.set(block.path, {
        kind,
        base,
        path: block.path,
        capabilities: [...caps],
        policies: [policyName],
      });
    }
  });
  return Array.from(byPath.values());
}

function stripLeadingSlash(s: string): string {
  return s.startsWith("/") ? s.slice(1) : s;
}

function segmentMatch(rulePath: string, reqPath: string): boolean {
  const isPrefix = rulePath.endsWith("*");
  const rule = (isPrefix ? rulePath.slice(0, -1) : rulePath).split("/");
  const req = reqPath.split("/");
  if (!isPrefix && rule.length !== req.length) return false;
  if (isPrefix && req.length < rule.length) return false;
  for (let i = 0; i < rule.length; i++) {
    const rp = rule[i];
    if (rp === "+") continue;
    if (isPrefix && i === rule.length - 1) {
      if (!req[i].startsWith(rp)) return false;
    } else if (rp !== req[i]) {
      return false;
    }
  }
  return true;
}

/** Resolve the single winning rule for `target`, or undefined. */
function selectWinner(rules: ClassifiedRule[], target: string): ClassifiedRule | undefined {
  const pick = (r: ClassifiedRule): boolean => {
    if (r.kind === "exact") return r.base === target || r.base === target.replace(/\/$/, "");
    if (r.kind === "prefix") return target.startsWith(r.base);
    return segmentMatch(r.path, target);
  };

  // Exact wins outright.
  const exact = rules.find((r) => r.kind === "exact" && pick(r));
  if (exact) return exact;

  // Otherwise the longest-literal prefix/segment match wins (approximates
  // the backend's WcPathDescr ordering).
  let best: ClassifiedRule | undefined;
  let bestLen = -1;
  for (const r of rules) {
    if (r.kind === "exact" || !pick(r)) continue;
    const literalLen = r.base.replace(/\+/g, "").length;
    if (literalLen > bestLen) {
      bestLen = literalLen;
      best = r;
    }
  }
  return best;
}

function verdictFor(rules: ClassifiedRule[], target: string, capability: string): PreviewVerdict {
  const best = selectWinner(rules, target);
  if (!best) {
    return {
      allowed: false,
      matchedPath: null,
      matchKind: "none",
      deniedByDeny: false,
      grantingPolicies: [],
      draftOnlyAllowed: false,
      preview: true,
    };
  }
  const deniedByDeny = best.capabilities.includes("deny");
  const isRoot = best.capabilities.includes("root");
  // A retired capability (`unsharable`) never matches anything: the server
  // drops it from a stored policy, so not even `root` grants it.
  const granted = !isRetiredCapability(capability) && (isRoot || best.capabilities.includes(capability));
  return {
    allowed: !deniedByDeny && granted,
    matchedPath: best.path,
    matchKind: best.kind,
    deniedByDeny,
    grantingPolicies: [...best.policies],
    draftOnlyAllowed: false,
    preview: true,
  };
}

/**
 * A lightweight, **non-authoritative** preview of whether `model` grants
 * `capability` on `path`. Mirrors the backend's exact > prefix > segment
 * precedence so the builder can show an instant verdict while typing, but
 * the real answer always comes from the backend dry-run.
 *
 * `attached` names the other policies a real token would carry (`default`
 * rides on every token). They are folded into one rule set exactly as
 * `ACL::new` does — identical path strings union, different ones compete —
 * so the preview shows the same cross-policy narrowing the dry-run reports:
 * a narrow rule in `default` *replaces* a broad rule in the draft. The
 * verdict the draft would give alone is reported as `draftOnlyAllowed`, so
 * the caller can point at the difference.
 *
 * Group- and scope-gated rules are excluded (the backend layers them
 * additively at authorize time and they need request context the client
 * does not have), so this can under-report a *grant*, never a narrowing.
 */
export function previewCapability(
  model: PolicyModel,
  path: string,
  capability: string,
  attached: PolicyModel[] = [],
): PreviewVerdict {
  const target = stripLeadingSlash(path);
  const draftOnly = verdictFor(flattenRules([model]), target, capability);
  if (!attached.length) return { ...draftOnly, draftOnlyAllowed: draftOnly.allowed };

  const combined = verdictFor(flattenRules([model, ...attached]), target, capability);
  return { ...combined, draftOnlyAllowed: draftOnly.allowed };
}

// ---------------------------------------------------------------------------
// Test-case helper
// ---------------------------------------------------------------------------

/** Most cases one Helper click may add; the rest are dropped and reported. */
export const HELPER_MAX_CASES = 200;

/** Sample segment standing in for a `*` / `+` wildcard in a generated path. */
/**
 * Paths where the built-in `default` and namespace-self policies grant `list`
 * behind `scopes = ["shared"]`. LIST waives the gate, so a draft that withholds
 * `list` there still lists (narrowed to shared entries) when run with them.
 * Mirrors DEFAULT_POLICY / SELF_NAMESPACE_POLICY in `policy_store.rs`.
 */
export const BUILTIN_GATED_LIST_PATHS = ["secret/*", "secret/data/*", "secret/metadata/*", "resources/*"];

/** {@link BUILTIN_GATED_LIST_PATHS} bare (root `default`) and under `namespace` when one is active. */
export function builtinGatedListPaths(namespace?: string | null): string[] {
  const ns = (namespace ?? "").replace(/^\/+|\/+$/g, "");
  return ns ? [...BUILTIN_GATED_LIST_PATHS, ...BUILTIN_GATED_LIST_PATHS.map((p) => `${ns}/${p}`)] : [...BUILTIN_GATED_LIST_PATHS];
}

export const HELPER_SAMPLE_SEGMENT = "helper-sample";

/** Segment used to build paths that no rule of the policy should reach. */
const HELPER_UNLISTED_SEGMENT = "__helper_unlisted__";

/**
 * Capabilities probed on every rule for a "must be denied" case. `root`,
 * `deny` and the `sql_*` set are left out: `root` is not grantable by a rule
 * worth testing, `deny` is the other side of the verdict, and a `sql_*`
 * capability is only ever checked on a synthetic path (features/sql-browser.md
 * §3.2), so a generic probe says nothing about it. A capability a rule lists
 * is always tested, whatever it is.
 */
const HELPER_PROBE_CAPABILITIES = [
  "read",
  "list",
  "create",
  "update",
  "delete",
  "patch",
  "sudo",
  "connect",
  ...SHARE_CAPABILITIES,
] as const;

/** Capabilities probed on a path no rule matches. */
const HELPER_UNLISTED_CAPABILITIES = ["read", "update", "delete"] as const;

export interface HelperCaseResult {
  /** New cases only: nothing here repeats an existing case or another entry. */
  cases: PolicyTestCase[];
  allow: number;
  deny: number;
  /** Candidates dropped because one already exists (path + capability). */
  duplicates: number;
  /** Candidates dropped because the preview disagreed with the intent
   *  (a broader or more specific rule decides) or cannot be evaluated here. */
  skipped: number;
  /** True when the cap cut candidates off. */
  truncated: boolean;
}

/** Concrete request path for a rule path: wildcards replaced by a sample segment. */
export function helperConcretePath(rulePath: string): string {
  const p = stripLeadingSlash(rulePath);
  const segments = p.split("/").map((s) => (s === "+" ? HELPER_SAMPLE_SEGMENT : s));
  let out = segments.join("/");
  if (out.endsWith("*")) out = out.slice(0, -1) + HELPER_SAMPLE_SEGMENT;
  return out;
}

function caseKey(path: string, capability: string): string {
  return `${stripLeadingSlash(path.trim())}\u0000${capability}`;
}

/**
 * Generate effectivity test cases from a policy's path rules, to be reviewed
 * and edited by the operator before they are run or saved:
 *
 *  1. every capability a rule lists is expected `allow` on the rule's concrete
 *     path (a rule carrying `deny` expects `deny` for all of them instead);
 *  2. every probe capability the rule does not list is expected `deny`;
 *  3. a few paths no rule matches are expected `deny` for read/update/delete.
 *
 * Every expectation is checked with {@link previewCapability} and a candidate
 * is dropped, never emitted wrongly, when the preview disagrees with the
 * intent — typically because another rule overlaps. The preview excludes
 * group- and scope-gated rules, so those yield no cases. Rules needing a
 * required parameter other than `env` are skipped too, since a case cannot
 * supply it. The expectations stay non-authoritative: Run decides.
 */
export function generateHelperCases(
  blocks: PolicyBlock[],
  existing: Pick<PolicyTestCase, "path" | "capability">[] = [],
  max: number = HELPER_MAX_CASES,
  attachedGatedListPaths: string[] = [],
): HelperCaseResult {
  const model: PolicyModel = { blocks };
  const seen = new Set(existing.map((c) => caseKey(c.path, c.capability)));
  const out: PolicyTestCase[] = [];
  const result: HelperCaseResult = { cases: out, allow: 0, deny: 0, duplicates: 0, skipped: 0, truncated: false };

  // The backend waives the group/scope gate for LIST: a gated rule that lists
  // `list` (or `root`) grants it on every path it covers, narrowed to the
  // permitted entries in the response, even where a more specific ungated rule
  // withholds it. The preview excludes gated rules, so it would call that
  // `deny`; a `deny` expectation for list there would fail every Run.
  const gatedListRules: ClassifiedRule[] = blocks
    .filter((b) => (b.groups?.length || b.scopes?.length) && b.path.trim())
    .filter((b) => b.capabilities.includes("list") || b.capabilities.includes("root"))
    .map((b) => ({ ...classifyPath(b.path), path: b.path, capabilities: b.capabilities, policies: [] }));
  // The same waiver applies to scope-gated `list` rules of the policies a case
  // runs with besides the draft (`default` and the implicit namespace-self
  // policy): the server attaches them, the draft does not contain them.
  for (const path of attachedGatedListPaths) {
    gatedListRules.push({ ...classifyPath(path), path, capabilities: ["list"], policies: [] });
  }

  const push = (path: string, capability: string, expect: "allow" | "deny", env?: string) => {
    const key = caseKey(path, capability);
    if (seen.has(key)) {
      result.duplicates++;
      return;
    }
    if (expect === "deny" && capability === "list" && selectWinner(gatedListRules, stripLeadingSlash(path))) {
      result.skipped++;
      return;
    }
    if (out.length >= max) {
      result.truncated = true;
      return;
    }
    // Only a verdict the preview confirms is worth proposing.
    const v = previewCapability(model, path, capability);
    if (v.allowed !== (expect === "allow")) {
      result.skipped++;
      return;
    }
    seen.add(key);
    out.push({ path, capability, expect, note: "helper", ...(env ? { env } : {}) });
    result[expect]++;
  };

  // Rules the preview cannot judge: gated rules are layered additively on the
  // server, and extra required parameters cannot be supplied by a case.
  const evaluable = (b: PolicyBlock) =>
    !b.groups?.length && !b.scopes?.length && (b.requiredParameters ?? []).every((p) => p === "env");

  const rules = blocks.filter((b) => b.path.trim());
  const unevaluable = rules.filter((b) => !evaluable(b));
  result.skipped += unevaluable.length;
  const judged = rules.filter(evaluable);

  // 1 + 2: per-rule cases.
  for (const b of judged) {
    const path = helperConcretePath(b.path);
    const env = envRestrictionOf(b)[0];
    const listed = b.capabilities.filter((c) => c !== "deny" && c !== "root" && !isRetiredCapability(c));
    const denies = b.capabilities.includes("deny");
    if (denies) {
      const all = new Set<string>([...listed, ...HELPER_PROBE_CAPABILITIES]);
      for (const c of all) push(path, c, "deny", env);
      continue;
    }
    for (const c of listed) push(path, c, "allow", env);
    for (const c of HELPER_PROBE_CAPABILITIES) {
      if (!b.capabilities.includes(c) && !b.capabilities.includes("root")) push(path, c, "deny", env);
    }
  }

  // 3: paths no rule matches. The preview must report "no rule matched".
  const unlisted = new Set<string>(["sys/policies/acl/__helper__", `${HELPER_UNLISTED_SEGMENT}/x`]);
  for (const b of rules) {
    const segs = helperConcretePath(b.path).split("/").filter(Boolean);
    // Under the rule's parent, and beside it (under the grandparent).
    for (const keep of [segs.length - 1, segs.length - 2]) {
      if (keep < 0) continue;
      const prefix = segs.slice(0, keep).join("/");
      unlisted.add(`${prefix ? `${prefix}/` : ""}${HELPER_UNLISTED_SEGMENT}/x`);
    }
  }
  for (const path of unlisted) {
    if (previewCapability(model, path, "read").matchedPath !== null) {
      result.skipped++;
      continue;
    }
    for (const c of HELPER_UNLISTED_CAPABILITIES) push(path, c, "deny");
  }

  return result;
}
