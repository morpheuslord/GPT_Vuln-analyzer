export type Point3 = readonly [x: number, y: number, z: number];

const COS30 = Math.cos(Math.PI / 6);

/** Isometric projection: x runs down to the right, y down to the left, z straight up. */
export function project([x, y, z]: Point3): [number, number] {
  return [(x - y) * COS30, (x + y) * 0.5 - z];
}

/** SVG `points` for a list of 3D points. */
export function points(list: readonly Point3[]): string {
  return list.map((point) => project(point).map((value) => value.toFixed(1)).join(",")).join(" ");
}

/** The three visible faces of a box between two opposite corners. */
export function boxFaces([x0, y0, z0]: Point3, [x1, y1, z1]: Point3) {
  return {
    top: points([[x0, y0, z1], [x1, y0, z1], [x1, y1, z1], [x0, y1, z1]]),
    front: points([[x0, y1, z0], [x1, y1, z0], [x1, y1, z1], [x0, y1, z1]]),
    side: points([[x1, y0, z0], [x1, y1, z0], [x1, y1, z1], [x1, y0, z1]]),
  };
}

/** A circle lying flat ("xy") or standing across the x axis ("yz"). */
export function ringPoints([cx, cy, cz]: Point3, radius: number, plane: "xy" | "yz"): string {
  const steps = 28;
  return points(
    Array.from({ length: steps }, (_, i): Point3 => {
      const angle = (i / steps) * 2 * Math.PI;
      const a = radius * Math.cos(angle);
      const b = radius * Math.sin(angle);
      return plane === "xy" ? [cx + a, cy + b, cz] : [cx, cy + a, cz + b];
    }),
  );
}
