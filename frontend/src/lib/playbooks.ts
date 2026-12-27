import type { PlaybookPhase } from "@/api/types";

/** Las fases de un playbook, en orden (`services/soc_api/playbooks.py`). */
export const PHASES: Array<{ key: PlaybookPhase; label: string }> = [
  { key: "contencion", label: "CONTENCIÓN" },
  { key: "investigacion", label: "INVESTIGACIÓN" },
  { key: "erradicacion", label: "ERRADICACIÓN" },
  { key: "cierre", label: "CIERRE" },
];
