import { memo, useId, useRef } from "react";

import { ReconciliationInfo, type HalfMark } from "@/domain/reconciliation";
import { boxFaces, points, project, ringPoints, type Point3 } from "@/lib/isometric";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";

/*
 * The seal as a thing you could hold: two half discs on carriages that slide along a measuring
 * bench. The left carriage carries the measured result, the right one the model. They meet when
 * the two sides can be read together and stop short of each other in a conflict.
 */

const RADIUS = 50;
const CENTRE_Z = 88;
const BACK_Y = 40;
const FRONT_Y = 54;
const MIDDLE_X = 120;
/** How far each carriage sits from the middle: apart in a conflict, otherwise nearly touching. */
const GAP = { split: 23, closed: 1.5 };

function Box({ from, to }: { from: Point3; to: Point3 }) {
  const faces = boxFaces(from, to);
  return (
    <>
      <polygon className="iso-top" points={faces.top} />
      <polygon className="iso-front" points={faces.front} />
      <polygon className="iso-side" points={faces.side} />
    </>
  );
}

function Line({ through, faint }: { through: readonly Point3[]; faint?: boolean }) {
  return <polyline className={faint ? "iso-faint" : "iso-line"} points={points(through)} />;
}

function Ring({ at, radius, plane = "xy", face = "front" }: { at: Point3; radius: number; plane?: "xy" | "yz"; face?: "top" | "front" | "side" }) {
  return <polygon className={`iso-${face}`} points={ringPoints(at, radius, plane)} />;
}

/** The bed, its ruler, the two rails and the left end stop. It never changes. */
const Bench = memo(function Bench() {
  const corners: Point3[] = [[12, 88, 0], [228, 88, 0], [228, 12, 0]];
  const screws: Point3[] = [[12, 12, 18], [228, 12, 18], [12, 88, 18], [228, 88, 18]];
  return (
    <g>
      {corners.map(([x, y]) => (
        <g key={`${x}-${y}`}>
          <Ring at={[x, y, -6]} radius={8} face="side" />
          <Ring at={[x, y, -2]} radius={8} />
        </g>
      ))}
      <Box from={[0, 0, 0]} to={[240, 100, 13]} />
      <Box from={[6, 6, 13]} to={[234, 94, 18]} />
      <polygon className="iso-top" points={points([[14, 100, 3], [74, 100, 3], [74, 100, 10], [14, 100, 10]])} />
      <Line faint through={[[18, 100, 8], [66, 100, 8]]} />
      <Line faint through={[[18, 100, 5], [54, 100, 5]]} />
      {Array.from({ length: 41 }, (_, i) => {
        const x = 20 + i * 5;
        const major = i % 5 === 0;
        return <Line key={x} faint={!major} through={[[x, 92, 18], [x, major ? 84 : 88, 18]]} />;
      })}
      {screws.map((at) => (
        <Ring key={`${at[0]}-${at[1]}`} at={at} radius={2.4} />
      ))}
      <Box from={[10, 24, 18]} to={[18, 70, 40]} />
      <Box from={[18, 32, 20]} to={[222, 38, 25]} />
      <Box from={[18, 56, 20]} to={[222, 62, 25]} />
    </g>
  );
});

/** The right end stop with its thumb wheel, in front of the carriages. */
const EndStop = memo(function EndStop() {
  return (
    <g>
      <Box from={[222, 24, 18]} to={[230, 70, 40]} />
      {Array.from({ length: 6 }, (_, i) => (
        <Ring key={i} at={[231 + i * 2, 47, 29]} radius={9} plane="yz" face={i === 5 ? "top" : "side"} />
      ))}
      <Line through={[[242, 47, 23], [242, 47, 35]]} />
    </g>
  );
});

function HalfDisc({ x, left, mark, hatchId }: { x: number; left: boolean; mark: HalfMark; hatchId: string }) {
  const arc = Array.from({ length: 41 }, (_, i) => {
    const angle = ((left ? 90 : -90) + i * 4.5) * (Math.PI / 180);
    return { x: x + RADIUS * Math.cos(angle), z: CENTRE_Z + RADIUS * Math.sin(angle), angle };
  });
  const face = points(arc.map((p): Point3 => [p.x, FRONT_Y, p.z]));
  if (mark === "dashed") return <polygon points={face} fill="none" stroke="var(--ink)" strokeDasharray="4 3" />;

  // Only the part of the rim that faces the viewer is drawn; the rest is behind the disc.
  const rim = arc.slice(0, -1).flatMap((p, i) => {
    const next = arc[i + 1]!;
    const angle = (p.angle + next.angle) / 2;
    return Math.cos(angle) + 0.816 * Math.sin(angle) > -0.02 ? [i] : [];
  });
  const first = rim[0] ?? 0;
  const last = (rim.at(-1) ?? 0) + 1;
  const edge = arc.slice(first, last + 1);
  const fill = mark === "solid" ? "var(--ink)" : "var(--paper)";
  return (
    <g>
      {left ? (
        <polygon
          className="iso-side"
          points={points([[x, BACK_Y, CENTRE_Z - RADIUS], [x, FRONT_Y, CENTRE_Z - RADIUS], [x, FRONT_Y, CENTRE_Z + RADIUS], [x, BACK_Y, CENTRE_Z + RADIUS]])}
        />
      ) : null}
      <polygon
        fill="var(--iso-side)"
        points={points([...edge.map((p): Point3 => [p.x, BACK_Y, p.z]), ...[...edge].reverse().map((p): Point3 => [p.x, FRONT_Y, p.z])])}
      />
      <Line through={[[edge[0]!.x, FRONT_Y, edge[0]!.z], ...edge.map((p): Point3 => [p.x, BACK_Y, p.z]), [edge.at(-1)!.x, FRONT_Y, edge.at(-1)!.z]]} />
      {edge
        .filter((_, i) => i % 4 === 0)
        .map((p) => (
          <Line key={p.angle} faint through={[[p.x, BACK_Y + 1, p.z], [p.x, FRONT_Y - 1, p.z]]} />
        ))}
      <polygon points={face} fill={fill} stroke="var(--ink)" strokeWidth={1.1} strokeLinejoin="round" />
      {mark === "hatched" ? <polygon points={face} fill={`url(#${hatchId})`} /> : null}
      {mark === "checked" ? (
        <polyline
          points={points([[x - 32, FRONT_Y, CENTRE_Z - 2], [x - 22, FRONT_Y, CENTRE_Z - 14], [x - 8, FRONT_Y, CENTRE_Z + 16]])}
          fill="none"
          stroke="var(--ink)"
          strokeWidth={3}
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      ) : null}
    </g>
  );
}

function Carriage({ x, left, mark, hatchId }: { x: number; left: boolean; mark: HalfMark; hatchId: string }) {
  const from = left ? x - 46 : x;
  const to = left ? x : x + 46;
  const pointer = x + (left ? -3 : 3);
  return (
    <>
      <Box from={[from, 24, 24]} to={[to, 70, 36]} />
      <Line faint through={[[from + 5, 70, 30], [to - 5, 70, 30]]} />
      {[31, 63].flatMap((y) => [from + 7, to - 7].map((at) => <Ring key={`${at}-${y}`} at={[at, y, 36]} radius={1.8} />))}
      <HalfDisc x={x} left={left} mark={mark} hatchId={hatchId} />
      <Box from={[left ? x - 26 : x + 6, 54, 36]} to={[left ? x - 6 : x + 26, 59, 47]} />
      <Line through={[[pointer, 70, 24], [pointer, 82, 18]]} />
    </>
  );
}

/** A drawing of one reconciliation state. When the state changes, the carriages slide into place. */
export function SealBench({ state, className }: { state: string; className?: string }) {
  const svg = useRef<SVGSVGElement>(null);
  const hatchId = `bench-${useId().replace(/:/g, "")}`;
  const info = ReconciliationInfo.of(state);
  const gap = info.seal.split ? GAP.split : GAP.closed;

  useGSAP(
    () => {
      if (!motionAllowed()) return;
      const [x, y] = project([34, 0, 0]);
      const slide = { duration: 0.7, ease: "power3.inOut", clearProps: "transform" };
      gsap.from("[data-carriage=left]", { x: -x, y: -y, ...slide });
      gsap.from("[data-carriage=right]", { x, y, ...slide });
    },
    { scope: svg, dependencies: [state], revertOnUpdate: true },
  );

  return (
    <svg
      ref={svg}
      viewBox="-104 -96 330 288"
      role="img"
      aria-label={`${info.label}: two half discs on a measuring bench`}
      focusable="false"
      className={className}
    >
      <defs>
        <pattern id={hatchId} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(60)">
          <line y2="5" stroke="var(--ink)" strokeWidth="2" />
        </pattern>
      </defs>
      <Bench />
      <g data-carriage="left">
        <Carriage x={MIDDLE_X - gap} left mark={info.seal.left} hatchId={hatchId} />
      </g>
      <g data-carriage="right">
        <Carriage x={MIDDLE_X + gap} left={false} mark={info.seal.right} hatchId={hatchId} />
      </g>
      <EndStop />
    </svg>
  );
}
