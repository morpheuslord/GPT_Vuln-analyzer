/** How one half of the seal is drawn. */
export type HalfMark = "solid" | "empty" | "hatched" | "dashed" | "checked";

/**
 * The split seal: left half is the deterministic result, right half the model's.
 * `split` pushes the halves apart (conflict). Shapes differ per state so colour is
 * never the only signal (WCAG 1.4.1).
 */
export interface SealShape {
  left: HalfMark;
  right: HalfMark;
  split: boolean;
}

interface StateText {
  label: string;
  description: string;
  seal: SealShape;
  /** Mirrors spec section 7: may this state fail a CI gate? Display only. */
  gates: boolean;
  /** Sort position: the states that need a human first. */
  order: number;
}

const STATES: Record<string, StateText> = {
  CONFLICT: {
    label: "Conflict, needs review",
    description: "The measured result and the model disagree in a way only a person can settle.",
    seal: { left: "solid", right: "solid", split: true },
    gates: false,
    order: 0,
  },
  DET_DISPUTED: {
    label: "Measured, disputed",
    description: "A rule raised this and a model disputes it, citing a fact. The rule's result stands.",
    seal: { left: "solid", right: "hatched", split: false },
    gates: true,
    order: 1,
  },
  AGREE: {
    label: "Both agree",
    description: "A deterministic rule raised this and the model analysis agrees.",
    seal: { left: "solid", right: "solid", split: false },
    gates: true,
    order: 2,
  },
  DET_ONLY: {
    label: "Measured only",
    description: "A deterministic rule raised this; no model added to it.",
    seal: { left: "solid", right: "empty", split: false },
    gates: true,
    order: 3,
  },
  LLM_ONLY_SUPPORTED: {
    label: "Model, verified",
    description: "A model raised this and a deterministic re-check confirmed it.",
    seal: { left: "checked", right: "solid", split: false },
    gates: true,
    order: 4,
  },
  LLM_ONLY_UNVERIFIED: {
    label: "Hypothesis",
    description: "A model claim no deterministic check confirmed. It never fails a build.",
    seal: { left: "empty", right: "dashed", split: false },
    gates: false,
    order: 5,
  },
};

const UNKNOWN: StateText = {
  label: "Unknown state",
  description: "This server sent a state this version of the UI does not know.",
  seal: { left: "empty", right: "empty", split: false },
  gates: false,
  order: 6,
};

/** Display facts about a reconciliation state, including ones this build does not know. */
export class ReconciliationInfo {
  static readonly KNOWN = Object.keys(STATES);

  readonly state: string;
  readonly label: string;
  readonly description: string;
  readonly seal: SealShape;
  readonly gates: boolean;
  readonly order: number;
  readonly known: boolean;

  private constructor(state: string, text: StateText, known: boolean) {
    this.state = state;
    this.label = text.label;
    this.description = text.description;
    this.seal = text.seal;
    this.gates = text.gates;
    this.order = text.order;
    this.known = known;
  }

  static of(state: unknown): ReconciliationInfo {
    const key = typeof state === "string" ? state : String(state);
    const text = Object.hasOwn(STATES, key) ? STATES[key] : undefined;
    return new ReconciliationInfo(key, text ?? UNKNOWN, text !== undefined);
  }

  get isHypothesis(): boolean {
    return this.state === "LLM_ONLY_UNVERIFIED";
  }
}
