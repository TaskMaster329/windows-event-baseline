import { useEffect, useRef, useState } from "react";
import { platformLabel, type Platform } from "../platform";

const WAVE_KEY = "ea-platform-wave";
const COVER_MS = 900;
const REVEAL_HOLD_MS = 120;
const REVEAL_FADE_MS = 520;

export type WavePayload = {
  next: Platform;
  x: number;
  y: number;
  color: string;
  bright: string;
  radius: number;
  vw: number;
  vh: number;
};

export function platformWaveColors(platform: Platform): { color: string; bright: string } {
  if (platform === "windows") {
    return { color: "#0d9488", bright: "#2dd4bf" };
  }
  return { color: "#c2410c", bright: "#fb923c" };
}

export function coverRadius(x: number, y: number): number {
  const w = window.innerWidth;
  const h = window.innerHeight;
  return Math.ceil(Math.hypot(Math.max(x, w - x), Math.max(y, h - y)) + 32);
}

export function buildWavePayload(next: Platform, x: number, y: number): WavePayload {
  return {
    next,
    x,
    y,
    radius: coverRadius(x, y),
    vw: window.innerWidth,
    vh: window.innerHeight,
    ...platformWaveColors(next),
  };
}

export function readPendingWave(): WavePayload | null {
  try {
    const raw = sessionStorage.getItem(WAVE_KEY);
    if (!raw) return null;
    sessionStorage.removeItem(WAVE_KEY);
    return JSON.parse(raw) as WavePayload;
  } catch {
    sessionStorage.removeItem(WAVE_KEY);
    return null;
  }
}

export function stashWave(payload: WavePayload) {
  sessionStorage.setItem(WAVE_KEY, JSON.stringify(payload));
}

export function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function easeOutCubic(t: number) {
  return 1 - Math.pow(1 - t, 3);
}

type Mode = "idle" | "cover" | "reveal";

type Props = {
  mode: Mode;
  payload: WavePayload | null;
  onCovered?: () => void;
  onRevealed?: () => void;
};

/**
 * Manual rAF radius lerp. CSS `transition: r` on SVG is unreliable and often
 * jumps to full size (looks like a plain color flash). Callbacks are stored in
 * refs so parent re-renders do not cancel the in-flight wave.
 */
export default function PlatformWave({ mode, payload, onCovered, onRevealed }: Props) {
  const circleRef = useRef<SVGCircleElement>(null);
  const doneRef = useRef(false);
  const onCoveredRef = useRef(onCovered);
  const onRevealedRef = useRef(onRevealed);
  const [labelOn, setLabelOn] = useState(mode === "reveal");
  const [fading, setFading] = useState(false);

  onCoveredRef.current = onCovered;
  onRevealedRef.current = onRevealed;

  useEffect(() => {
    doneRef.current = false;
    setFading(false);
    setLabelOn(mode === "reveal");

    if (!payload || mode === "idle") return;

    const circle = circleRef.current;
    if (!circle) return;

    if (mode === "reveal") {
      circle.setAttribute("r", String(payload.radius));
      const hold = window.setTimeout(() => setFading(true), REVEAL_HOLD_MS);
      const finish = window.setTimeout(() => {
        if (doneRef.current) return;
        doneRef.current = true;
        onRevealedRef.current?.();
      }, REVEAL_HOLD_MS + REVEAL_FADE_MS + 40);
      return () => {
        window.clearTimeout(hold);
        window.clearTimeout(finish);
      };
    }

    circle.setAttribute("r", "0");
    let raf = 0;
    let start = 0;
    let cancelled = false;
    let holdTimer = 0;

    const tick = (now: number) => {
      if (cancelled) return;
      if (!start) start = now;
      const t = Math.min(1, (now - start) / COVER_MS);
      const eased = easeOutCubic(t);
      circle.setAttribute("r", String(payload.radius * eased));
      if (t >= 0.28) setLabelOn(true);
      if (t < 1) {
        raf = requestAnimationFrame(tick);
        return;
      }
      if (doneRef.current) return;
      doneRef.current = true;
      holdTimer = window.setTimeout(() => onCoveredRef.current?.(), 80);
    };

    raf = requestAnimationFrame(() => {
      raf = requestAnimationFrame(tick);
    });

    const safety = window.setTimeout(() => {
      if (doneRef.current || cancelled) return;
      doneRef.current = true;
      circle.setAttribute("r", String(payload.radius));
      onCoveredRef.current?.();
    }, COVER_MS + 500);

    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
      window.clearTimeout(safety);
      window.clearTimeout(holdTimer);
    };
    // Intentionally only mode + payload identity — not callback props.
  }, [mode, payload]);

  if (mode === "idle" || !payload) return null;

  const vw = payload.vw || window.innerWidth;
  const vh = payload.vh || window.innerHeight;

  return (
    <div
      className={["platform-wave", fading ? "platform-wave--fade" : ""].filter(Boolean).join(" ")}
      aria-hidden
    >
      <svg
        className="platform-wave__svg"
        width={vw}
        height={vh}
        viewBox={`0 0 ${vw} ${vh}`}
        preserveAspectRatio="none"
      >
        <circle
          ref={circleRef}
          cx={payload.x}
          cy={payload.y}
          r={mode === "reveal" ? payload.radius : 0}
          fill={payload.color}
        />
      </svg>
      <div className={["platform-wave__label", labelOn ? "is-on" : ""].join(" ")}>
        <span className="platform-wave__eyebrow">Event Analyzer</span>
        <span className="platform-wave__title">{platformLabel(payload.next)}</span>
      </div>
    </div>
  );
}
