import { useCallback, useState } from "react";
import type { KeyboardEvent, PointerEvent } from "react";

const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

/** A pane width that survives reloads; falls back to `initial` when storage is unavailable. */
export function usePaneWidth(key: string, initial: number, min: number, max: number) {
  const [width, setWidth] = useState(() => {
    try {
      const n = Number(window.localStorage.getItem(key));
      if (Number.isFinite(n) && n > 0) return clamp(n, min, max);
    } catch {
      /* storage unavailable: use the default */
    }
    return initial;
  });
  const commit = useCallback(
    (w: number) => {
      const next = clamp(w, min, max);
      setWidth(next);
      try {
        window.localStorage.setItem(key, String(next));
      } catch {
        /* not persisted */
      }
    },
    [key, min, max],
  );
  return [width, commit] as const;
}

/**
 * Vertical drag handle between two panes. `edge` is the side of the resized
 * pane the handle sits on: "right" for a left-hand pane, "left" for a right-hand one.
 */
export function PaneResizer({
  label,
  width,
  onResize,
  edge,
}: {
  label: string;
  width: number;
  onResize: (w: number) => void;
  /** "bottom" = a horizontal handle under a top pane whose height is `width`. */
  edge: "left" | "right" | "bottom";
}) {
  const vertical = edge === "bottom";
  const sign = edge === "left" ? -1 : 1;

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const start = vertical ? e.clientY : e.clientX;
    const startW = width;
    const target = e.currentTarget;
    target.setPointerCapture(e.pointerId);
    const move = (ev: globalThis.PointerEvent) => onResize(startW + sign * ((vertical ? ev.clientY : ev.clientX) - start));
    const up = () => {
      target.removeEventListener("pointermove", move);
      target.removeEventListener("pointerup", up);
      target.removeEventListener("pointercancel", up);
    };
    target.addEventListener("pointermove", move);
    target.addEventListener("pointerup", up);
    target.addEventListener("pointercancel", up);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 40 : 10;
    const dec = vertical ? "ArrowUp" : "ArrowLeft";
    const inc = vertical ? "ArrowDown" : "ArrowRight";
    if (e.key === dec) onResize(width - sign * step);
    else if (e.key === inc) onResize(width + sign * step);
    else return;
    e.preventDefault();
  };

  return (
    <div
      role="separator"
      aria-orientation={vertical ? "horizontal" : "vertical"}
      aria-label={label}
      aria-valuenow={width}
      tabIndex={0}
      onPointerDown={onPointerDown}
      onKeyDown={onKeyDown}
      className={`shrink-0 touch-none ${vertical ? "h-1 cursor-row-resize" : "w-1 cursor-col-resize"} bg-transparent hover:bg-[var(--color-border)] focus:bg-[var(--color-border)] focus:outline-none`}
    />
  );
}
