// tsc does not copy non-TS files; the node needs its icon and codex next to the compiled node.
import { cpSync } from 'node:fs';

for (const file of ['gva.svg', 'Gva.node.json']) {
	cpSync(`nodes/Gva/${file}`, `dist/nodes/Gva/${file}`);
}
