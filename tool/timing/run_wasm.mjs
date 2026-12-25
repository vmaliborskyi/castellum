// Runs the dart2wasm build of ct_timing in Node: node run_wasm.mjs <dir> [samples]
import { readFile } from 'node:fs/promises';
const dir = process.argv[2];
const m = await import(`${dir}/ct.mjs`);
const app = await m.compile(await readFile(`${dir}/ct.wasm`));
const inst = await app.instantiate({});
inst.invokeMain(...process.argv.slice(3));
