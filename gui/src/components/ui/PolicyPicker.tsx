import { useCallback, useEffect, useId, useState } from "react";
import type { KeyboardEvent } from "react";

import * as api from "../../lib/api";
import { extractError } from "../../lib/error";

/** What is wrong with a picker's state; anything but `stale` blocks saving. */
export interface PolicyPickerProblems {
  /** Selected names that are not existing policies and were not saved before. */
  invalid: string[];
  /** Saved names that no longer exist: kept, but flagged so they can be removed. */
  stale: string[];
  /** Why the text still in the input blocks saving, or `null` when it is empty. */
  pending: string | null;
  /** Nothing selected although at least one policy is required. */
  missing: boolean;
}

/**
 * Judge a picker state. `options` is `null` while the policy list is not
 * loaded: then no name can be called unknown (and nothing can be typed).
 */
export function policyPickerProblems(
  selected: string[],
  saved: string[],
  options: string[] | null,
  query: string,
  required: boolean,
): PolicyPickerProblems {
  const known = (p: string) => options === null || options.includes(p);
  const q = query.trim();
  let pending: string | null = null;
  if (q) {
    const exact = options?.find((o) => o.toLowerCase() === q.toLowerCase());
    if (!exact) pending = `“${q}” is not an existing policy.`;
    else if (selected.includes(exact)) pending = `“${exact}” is already added; clear the field.`;
    else pending = `Press Enter to add “${exact}”, or clear the field.`;
  }
  return {
    invalid: selected.filter((p) => !known(p) && !saved.includes(p)),
    stale: selected.filter((p) => !known(p) && saved.includes(p)),
    pending,
    missing: required && selected.length === 0,
  };
}

export function policyPickerValid(p: PolicyPickerProblems): boolean {
  return p.invalid.length === 0 && p.pending === null && !p.missing;
}

type ListState =
  | { kind: "loading" }
  | { kind: "ok"; options: string[] }
  | { kind: "error"; message: string };

interface PolicyPickerProps {
  label: string;
  /** Selected policy names. */
  selected: string[];
  onChange: (next: string[]) => void;
  /** Names already persisted: one that no longer exists stays, flagged. */
  saved?: string[];
  /** At least one policy must be selected. */
  required?: boolean;
  /** Told whenever the picker's state becomes savable or not. */
  onValidityChange?: (valid: boolean) => void;
  helpText?: string;
  placeholder?: string;
}

/**
 * Multi-select over the vault's existing policies (`list_policies`, never
 * `root`): removable chips, filtered suggestions, ArrowUp/ArrowDown, Enter
 * (exact match or highlighted entry), Escape, Backspace. A typed name that
 * is not a policy is flagged invalid. No free-text fallback on a load error.
 */
export function PolicyPicker({
  label,
  selected,
  onChange,
  saved,
  required = false,
  onValidityChange,
  helpText,
  placeholder,
}: PolicyPickerProps) {
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const baseId = useId();
  const inputId = `${baseId}-input`;
  const listboxId = `${baseId}-listbox`;
  const messagesId = `${baseId}-messages`;

  const load = useCallback(async () => {
    setList({ kind: "loading" });
    try {
      const result = await api.listPolicies();
      if (!result || !Array.isArray(result.policies)) {
        throw new Error("the server returned no policy list");
      }
      setList({ kind: "ok", options: result.policies.filter((p) => p !== "root") });
    } catch (e) {
      setList({ kind: "error", message: extractError(e) });
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const options = list.kind === "ok" ? list.options : null;
  const problems = policyPickerProblems(selected, saved ?? [], options, query, required);
  const valid = policyPickerValid(problems);

  useEffect(() => {
    onValidityChange?.(valid);
  }, [valid, onValidityChange]);

  const q = query.trim().toLowerCase();
  const suggestions = (options ?? [])
    .filter((p) => !selected.includes(p))
    .filter((p) => (q ? p.toLowerCase().includes(q) : true));
  const listOpen = open && suggestions.length > 0;

  function add(policy: string) {
    if (!options?.includes(policy) || selected.includes(policy)) return;
    onChange([...selected, policy]);
    setQuery("");
    setActive(-1);
  }

  function remove(policy: string) {
    onChange(selected.filter((p) => p !== policy));
  }

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        if (!suggestions.length) return;
        setOpen(true);
        setActive((i) => (i + 1) % suggestions.length);
        return;
      case "ArrowUp":
        e.preventDefault();
        if (!suggestions.length) return;
        setOpen(true);
        setActive((i) => (i <= 0 ? suggestions.length - 1 : i - 1));
        return;
      case "Enter": {
        e.preventDefault();
        // Only an explicit choice is added: an exact name, or the entry the
        // arrows highlighted. Anything else stays flagged in the field.
        const exact = options?.find((p) => p.toLowerCase() === q && !selected.includes(p));
        if (exact) add(exact);
        else if (listOpen && active >= 0 && active < suggestions.length) add(suggestions[active]);
        return;
      }
      case "Escape":
        if (listOpen) {
          // Close the list, not the dialog around it.
          e.preventDefault();
          e.stopPropagation();
          setOpen(false);
          setActive(-1);
        }
        return;
      case "Backspace":
        if (!query && selected.length) remove(selected[selected.length - 1]);
        return;
    }
  }

  const blocking = problems.pending !== null || problems.invalid.length > 0 || problems.missing;
  const border = blocking
    ? "border-[var(--color-danger)]"
    : problems.stale.length
      ? "border-amber-500"
      : "border-[var(--color-border)]";

  return (
    <div className="space-y-1 min-w-0">
      <label htmlFor={inputId} className="block text-sm font-medium text-[var(--color-text-muted)]">
        {label}
      </label>
      <div
        className={`w-full min-w-0 bg-[var(--color-bg)] border rounded-lg px-2 py-1.5
          focus-within:ring-2 focus-within:ring-[var(--color-primary)]/40 focus-within:border-[var(--color-primary)] ${border}`}
      >
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {selected.map((p) => {
            const status = problems.invalid.includes(p) ? "invalid" : problems.stale.includes(p) ? "stale" : "ok";
            const tone =
              status === "invalid"
                ? "bg-[var(--color-danger)]/15 text-[var(--color-danger)]"
                : status === "stale"
                  ? "bg-amber-500/20 text-amber-600"
                  : "bg-[var(--color-primary)]/15 text-[var(--color-primary)]";
            return (
              <span
                key={p}
                data-testid={`policy-chip-${p}`}
                data-status={status}
                className={`inline-flex min-w-0 max-w-full items-center gap-1 rounded-md px-2 py-0.5 text-xs ${tone}`}
              >
                <span className="truncate" title={p}>
                  {p}
                </span>
                {status !== "ok" && <span aria-hidden="true">⚠</span>}
                <button
                  type="button"
                  onClick={() => remove(p)}
                  className="leading-none hover:opacity-70"
                  aria-label={`Remove ${p}`}
                >
                  ×
                </button>
              </span>
            );
          })}
          <input
            id={inputId}
            role="combobox"
            aria-expanded={listOpen}
            aria-controls={listboxId}
            aria-autocomplete="list"
            aria-activedescendant={listOpen && active >= 0 ? `${baseId}-opt-${active}` : undefined}
            aria-invalid={problems.pending !== null}
            aria-describedby={messagesId}
            value={query}
            disabled={list.kind !== "ok"}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(-1);
              setOpen(true);
            }}
            onFocus={() => setOpen(true)}
            onBlur={() => setTimeout(() => setOpen(false), 120)}
            onKeyDown={onKeyDown}
            autoComplete="off"
            spellCheck={false}
            data-1p-ignore="true"
            placeholder={
              list.kind === "loading"
                ? "Loading policies…"
                : list.kind === "error"
                  ? "Policy list unavailable"
                  : selected.length
                    ? ""
                    : placeholder || "Type to search policies…"
            }
            className="flex-1 min-w-[8rem] bg-transparent px-1 py-0.5 text-sm focus:outline-none placeholder:text-[var(--color-text-muted)]/50 disabled:cursor-not-allowed"
          />
        </div>
      </div>
      {listOpen && (
        <div className="relative">
          <ul
            id={listboxId}
            role="listbox"
            aria-label={`${label} suggestions`}
            className="absolute z-10 mt-1 max-h-48 w-full overflow-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] py-1 shadow-lg"
          >
            {suggestions.map((p, i) => (
              <li
                key={p}
                id={`${baseId}-opt-${i}`}
                role="option"
                aria-selected={i === active}
                // onMouseDown (not onClick) so the add fires before the
                // input's onBlur closes the list.
                onMouseDown={(e) => {
                  e.preventDefault();
                  add(p);
                }}
                onMouseEnter={() => setActive(i)}
                className={`cursor-pointer truncate px-3 py-1.5 text-sm ${
                  i === active ? "bg-[var(--color-primary)]/15" : "hover:bg-[var(--color-primary)]/10"
                }`}
                title={p}
              >
                {p}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div id={messagesId} className="space-y-0.5">
        {list.kind === "error" && (
          <p className="text-xs text-[var(--color-danger)]">
            Could not load the policy list: {list.message}. No policy can be added until it loads; the ones
            shown are kept.{" "}
            <button type="button" onClick={() => void load()} className="underline hover:opacity-70">
              Retry
            </button>
          </p>
        )}
        {problems.pending && <p className="text-xs text-[var(--color-danger)]">{problems.pending}</p>}
        {problems.invalid.length > 0 && (
          <p className="text-xs text-[var(--color-danger)]">
            Not an existing policy: {problems.invalid.join(", ")}. Remove{" "}
            {problems.invalid.length > 1 ? "them" : "it"} to save.
          </p>
        )}
        {problems.stale.length > 0 && (
          <p className="text-xs text-amber-600">
            No longer an existing policy: {problems.stale.join(", ")}. Kept as saved; remove{" "}
            {problems.stale.length > 1 ? "them" : "it"} if obsolete.
          </p>
        )}
        {problems.missing && (
          <p className="text-xs text-[var(--color-danger)]">At least one policy is required.</p>
        )}
        {!blocking && !problems.stale.length && list.kind !== "error" && helpText && (
          <p className="text-xs text-[var(--color-text-muted)]">{helpText}</p>
        )}
      </div>
    </div>
  );
}
