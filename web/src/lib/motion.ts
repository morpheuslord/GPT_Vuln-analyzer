import { useGSAP } from "@gsap/react";
import { gsap } from "gsap";

gsap.registerPlugin(useGSAP);
gsap.defaults({ duration: 0.4, ease: "power3.out" });

/**
 * May things move right now? Only when the system does not ask for less motion and the reader has
 * not turned motion off in Settings. Every GSAP call in the app asks this first and does nothing
 * otherwise, and every animation ends in the page's normal state, so nothing depends on it.
 */
export function motionAllowed(): boolean {
  if (document.documentElement.dataset.motion === "off") return false;
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: no-preference)").matches;
}

export { gsap, useGSAP };
