import { useEffect, useId, useRef, useState } from "react";

export type Mood = "watching" | "alert" | "asleep";

const REACH = 3.2;

/** Two eyes that follow the pointer, blink, open wide for an approval and fall shut at the end. */
export function Owl({ mood }: { mood: Mood }) {
  const svg = useRef<SVGSVGElement>(null);
  const [winking, setWinking] = useState<Record<string, boolean>>({});
  const id = useId();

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
    <g
      className={`owl-eye ${side} ${winking[side] ? "owl-winking" : ""}`}
      onClick={() => {
        // Without the animation nothing would end the wink.
        if (mood === "asleep" || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
        setWinking((eyes) => ({ ...eyes, [side]: true }));
      }}
      onAnimationEnd={(event) => event.animationName === "owl-wink" && setWinking((eyes) => ({ ...eyes, [side]: false }))}
    >
      <linearGradient id={id + side + "lid"} x1="0" y1="0" x2="0" y2="1">
        <stop offset="0.4" stopColor="#4a3414" />
        <stop offset="1" stopColor="#b9821f" />
      </linearGradient>
      <clipPath id={id + side}><circle cx={cx} cy="14" r="12" /></clipPath>
      <circle cx={cx} cy="14" r="12" className="owl-iris" />
      <g className="owl-pupil">
        <circle cx={cx} cy="14" r="7" fill="#14120e" />
        <circle cx={cx - 2.5} cy="11" r="1.8" className="owl-iris" />
      </g>
      {/* Drawn closed and moved out of the eye. Both lids meet on the same curve. */}
      <g clipPath={`url(#${id + side})`}>
        <g className="owl-lower-lid">
          <path d={`M${cx - 13} 16Q${cx} 23 ${cx + 13} 16V28H${cx - 13}Z`} />
        </g>
        <g className="owl-upper-lid">
          <path fill={`url(#${id + side}lid)`} d={`M${cx - 13} 16Q${cx} 23 ${cx + 13} 16V-12H${cx - 13}Z`} />
          <path className="owl-crease" d={`M${cx - 10} 6Q${cx} 11 ${cx + 10} 6M${cx - 11} 11Q${cx} 17 ${cx + 11} 11`} />
          <path className="owl-feather" d={[-7, -3.5, 0, 3.5, 7].map((dx) => `M${cx + dx} ${8 - Math.abs(dx) / 4}v2.4m0 2.6v2.4`).join("")} />
          <path className="owl-lash" d={`M${cx - 13} 16Q${cx} 23 ${cx + 13} 16`} />
        </g>
      </g>
      <circle cx={cx} cy="14" r="11.6" className="owl-rim" />
    </g>
  );

  return (
    <svg
      ref={svg}
      className={`owl owl-${mood}`}
      viewBox="-2 0 58 30"
      width="76"
      height="39"
      aria-hidden="true"
    >
      {eye(13, "owl-left")}
      {eye(41, "owl-right")}
      <path d="M27 16l3 5-3 6-3-6z" fill="#f6ecd6" />
    </svg>
  );
}
