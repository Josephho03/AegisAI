import { useEffect, useRef, useState } from "react";

export const still = () => typeof matchMedia !== "function" || matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Counts from the value shown before to the new one, so a change is noticed. */
export function Count({ value }: { value: number }) {
  const [shown, setShown] = useState(() => (still() ? value : 0)), from = useRef(shown);
  useEffect(() => {
    if (still()) { from.current = value; setShown(value); return; }
    const start = performance.now(), base = from.current;
    let frame = requestAnimationFrame(function step(now) {
      const t = Math.min(1, (now - start) / 800);
      from.current = Math.round(base + (value - base) * (1 - (1 - t) ** 3));
      setShown(from.current);
      if (t < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return <>{shown}</>;
}

/** Tells the card under the pointer where the light falls. */
export function useSpotlight() {
  useEffect(() => {
    if (still()) return;
    const move = (e: PointerEvent) => {
      const card = e.target instanceof Element ? e.target.closest<HTMLElement>(".card") : null;
      if (!card) return;
      const box = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - box.left}px`);
      card.style.setProperty("--my", `${e.clientY - box.top}px`);
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => window.removeEventListener("pointermove", move);
  }, []);
}

/** Drawn once, when every independent check has passed. */
export function Seal() {
  return <svg className="seal" viewBox="0 0 64 64" aria-hidden><circle className="n" cx="32" cy="32" r="29" /><circle className="d" pathLength="1" cx="32" cy="32" r="23" transform="rotate(-90 32 32)" /><path className="d t" pathLength="1" d="m22 33 7 7 14-15" /></svg>;
}
