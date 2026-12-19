import React, { useEffect, useLayoutEffect, useRef, useState } from "react";

interface TipState {
  text: string;
  anchorRect: DOMRect;
}

function resolveTipElement(target: EventTarget | null): {
  el: HTMLElement;
  text: string;
} | null {
  if (!(target instanceof Element)) return null;
  let cur: Element | null = target;
  while (cur && cur !== document.body && cur !== document.documentElement) {
    if (cur instanceof HTMLElement) {
      // Migrate native HTML `title` -> `data-tip` so WKWebView never delays 2s or shows duplicate box
      const rawTitle = cur.getAttribute("title");
      if (rawTitle && rawTitle.trim()) {
        cur.setAttribute("data-tip", rawTitle.trim());
        cur.removeAttribute("title");
      }
      const tip = cur.getAttribute("data-tip");
      if (tip && tip.trim()) {
        return { el: cur, text: tip.trim() };
      }
    }
    cur = cur.parentElement;
  }
  return null;
}

export const GlobalTooltip: React.FC = () => {
  const [tip, setTip] = useState<TipState | null>(null);
  const [coords, setCoords] = useState<{ left: number; top: number; above: boolean } | null>(
    null
  );
  const activeElRef = useRef<HTMLElement | null>(null);
  const hoverTimerRef = useRef<number | null>(null);
  const boxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const clearTimer = () => {
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
        hoverTimerRef.current = null;
      }
    };

    const showForTarget = (target: EventTarget | null, immediate = false) => {
      const found = resolveTipElement(target);
      clearTimer();
      if (!found) {
        activeElRef.current = null;
        setTip(null);
        return;
      }
      const { el, text } = found;
      if (immediate || activeElRef.current === el) {
        activeElRef.current = el;
        setTip({ text, anchorRect: el.getBoundingClientRect() });
      } else {
        activeElRef.current = el;
        hoverTimerRef.current = window.setTimeout(() => {
          if (activeElRef.current === el && document.contains(el)) {
            const latest = el.getAttribute("data-tip") || text;
            setTip({ text: latest, anchorRect: el.getBoundingClientRect() });
          }
        }, 65);
      }
    };

    const onPointerOver = (e: PointerEvent) => {
      showForTarget(e.target, false);
    };

    const onPointerDown = (e: PointerEvent) => {
      // Show immediately when clicking/pointing an icon button, and refresh text after React state toggle
      showForTarget(e.target, true);
      window.setTimeout(() => {
        const el = activeElRef.current;
        if (el && document.contains(el)) {
          const rawTitle = el.getAttribute("title");
          if (rawTitle && rawTitle.trim()) {
            el.setAttribute("data-tip", rawTitle.trim());
            el.removeAttribute("title");
          }
          const updated = el.getAttribute("data-tip");
          if (updated && updated.trim()) {
            setTip({ text: updated.trim(), anchorRect: el.getBoundingClientRect() });
          }
        } else {
          activeElRef.current = null;
          setTip(null);
        }
      }, 40);
    };

    const onPointerOut = (e: PointerEvent) => {
      const activeEl = activeElRef.current;
      if (!activeEl) return;
      const rel = e.relatedTarget;
      if (rel instanceof Node && activeEl.contains(rel)) return;
      clearTimer();
      activeElRef.current = null;
      setTip(null);
    };

    const onDismiss = () => {
      clearTimer();
      activeElRef.current = null;
      setTip(null);
    };

    document.addEventListener("pointerover", onPointerOver, true);
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("pointerout", onPointerOut, true);
    window.addEventListener("scroll", onDismiss, true);
    window.addEventListener("keydown", onDismiss, true);
    window.addEventListener("blur", onDismiss);

    return () => {
      clearTimer();
      document.removeEventListener("pointerover", onPointerOver, true);
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("pointerout", onPointerOut, true);
      window.removeEventListener("scroll", onDismiss, true);
      window.removeEventListener("keydown", onDismiss, true);
      window.removeEventListener("blur", onDismiss);
    };
  }, []);

  useLayoutEffect(() => {
    if (!tip || !boxRef.current) {
      setCoords(null);
      return;
    }
    const box = boxRef.current.getBoundingClientRect();
    const r = tip.anchorRect;
    const gap = 7;

    let above = false;
    let top = r.bottom + gap;
    if (top + box.height > window.innerHeight - 8) {
      above = true;
      top = Math.max(8, r.top - box.height - gap);
    }

    let left = r.left + r.width / 2 - box.width / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - box.width - 8));

    setCoords({ left, top, above });
  }, [tip]);

  if (!tip) return null;

  return (
    <div
      ref={boxRef}
      style={
        coords
          ? { left: `${coords.left}px`, top: `${coords.top}px`, opacity: 1 }
          : { left: "-9999px", top: "-9999px", opacity: 0 }
      }
      className="fixed z-[9999] pointer-events-none px-2.5 py-1.5 rounded-lg bg-slate-900/95 dark:bg-slate-100/95 text-white dark:text-slate-900 text-[11.5px] font-medium leading-snug shadow-xl border border-white/10 dark:border-black/10 backdrop-blur-md max-w-[300px] whitespace-normal break-words transition-opacity duration-75"
    >
      {tip.text}
    </div>
  );
};
