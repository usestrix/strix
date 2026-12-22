import { useEffect, useRef, useState } from "react";

export type Mood = "watching" | "alert" | "asleep";

const REACH = 3.2;

/** Two eyes that follow the pointer, blink, open wide for an approval and close at the end. */
export function Owl({ mood }: { mood: Mood }) {
  const svg = useRef<SVGSVGElement>(null);
  const [winking, setWinking] = useState(false);

  useEffect(() => {
    if (mood === "asleep" || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let frame = 0;
    const look = (event: PointerEvent) => {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const box = svg.current?.getBoundingClientRect();
        if (!box) return;
        const x = event.clientX - (box.left + box.width / 2);
        const y = event.clientY - (box.top + box.height / 2);
        const reach = Math.min(1, Math.hypot(x, y) / 200) * REACH;
        const angle = Math.atan2(y, x);
        svg.current?.style.setProperty("--x", `${Math.cos(angle) * reach}px`);
        svg.current?.style.setProperty("--y", `${Math.sin(angle) * reach}px`);
      });
    };
    addEventListener("pointermove", look, { passive: true });
    return () => {
      removeEventListener("pointermove", look);
      cancelAnimationFrame(frame);
    };
  }, [mood]);

  const eye = (cx: number, side: string) => (
    <g className={`owl-eye ${side}`}>
      <circle cx={cx} cy="14" r="12" className="owl-iris" />
      <g className="owl-pupil">
        <circle cx={cx} cy="14" r="7" fill="#14120e" />
        <circle cx={cx - 2.5} cy="11" r="1.8" className="owl-iris" />
      </g>
    </g>
  );

  return (
    <svg
      ref={svg}
      className={`owl owl-${mood} ${winking ? "owl-wink" : ""}`}
      viewBox="-2 0 58 30"
      width="76"
      height="39"
      aria-hidden="true"
      onClick={() => setWinking(true)}
      onAnimationEnd={(event) => event.animationName === "owl-wink" && setWinking(false)}
    >
      {eye(13, "owl-left")}
      {eye(41, "owl-right")}
      <path d="M27 16l3 5-3 6-3-6z" fill="#f6ecd6" />
    </svg>
  );
}
