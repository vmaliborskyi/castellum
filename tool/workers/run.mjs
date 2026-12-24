// Runs the Castellum self-test inside workerd (the Cloudflare Workers
// runtime) through Miniflare. Compiles bin/selftest.dart with dart2js
// (default) or dart2wasm (`node run.mjs wasm`), wraps it into a module
// worker, runs every case as its own request and prints one line per case
// with its wall time (clocks are frozen inside a request, so the time is
// measured outside; CPU limits are not enforced locally, so compare the
// times with the plan's limit by hand). Exit code 1 if any case fails.
//
// Only dart2js is supported on Workers from Dart 3.14: dart2wasm then
// requires the js-string builtins at compile time, and Workers compile an
// imported .wasm module without them (instantiate fails on the
// "wasm:js-string" import; workerd 2026-12-17). `wasm` mode is kept to
// see when that changes.
import { execFileSync } from 'node:child_process';
import { readFileSync, mkdirSync } from 'node:fs';
import { Miniflare } from 'miniflare';

const dart = process.env.DART || 'dart';
const mode = process.argv.includes('wasm') ? 'wasm' : 'js';
// `node run.mjs bench [runs]`: instead of the self-test, time the bench-*
// cases (Composite ML-DSA for Archy) one operation per request, `runs`
// times each (default 100), and print median and p95 of the wall time
// minus the median of an empty request.
const bench = process.argv.includes('bench');
const runs = Number(process.argv.find((a) => /^\d+$/.test(a)) ?? 100);
const here = new URL('.', import.meta.url).pathname;
const build = here + 'build/';
mkdirSync(build, { recursive: true });

// Shared by both modes. workerd refuses random numbers at global scope, so
// Dart's main() runs only inside a request; and it does not count a pending
// setImmediate as work, so dart2js must schedule async continuations as
// microtasks or workerd cancels the request as hung.
const prelude = `
globalThis.scheduleImmediate = (callback) => queueMicrotask(callback);
`;
const handler = (start) => `
export default {
  async fetch(request) {
    const name = new URL(request.url).searchParams.get('case') ?? '';
    const run = await ${start};
    return await new Promise((resolve) => {
      globalThis.castellumCase = name;
      globalThis.castellumReport = (json) => resolve(new Response(json));
      run();
    });
  },
};
`;

let modules;
if (mode === 'js') {
  execFileSync(dart, ['compile', 'js', '-O2', '-o', build + 'selftest.js', here + 'bin/selftest.dart'], { stdio: 'inherit', cwd: here });
  const program = readFileSync(build + 'selftest.js', 'utf8');
  const worker = `${prelude}
globalThis.dartMainRunner = (main, args) => { globalThis.__castellumMain = () => main(args); };
${program}
${handler('Promise.resolve(globalThis.__castellumMain)')}`;
  modules = { 'worker.mjs': { type: 'esm', contents: worker } };
} else {
  execFileSync(dart, ['compile', 'wasm', '-O2', '-o', build + 'selftest.wasm', here + 'bin/selftest.dart'], { stdio: 'inherit', cwd: here });
  // Workers cannot compile WebAssembly from bytes at run time; the module
  // is imported, already compiled, and handed to the dart2wasm loader.
  const loader = readFileSync(build + 'selftest.mjs', 'utf8') +
    `\nexport function fromModule(module) { return new CompiledApp(module, {builtins: ['js-string']}); }\n`;
  const worker = `${prelude}
import wasm from './selftest.wasm';
import { fromModule } from './loader.mjs';
let app;
async function start() {
  app ??= await fromModule(wasm).instantiate({});
  return () => app.invokeMain();
}
${handler('start()')}`;
  modules = {
    'worker.mjs': { type: 'esm', contents: worker },
    'loader.mjs': { type: 'esm', contents: loader },
    'selftest.wasm': { type: 'wasm', contents: new Uint8Array(readFileSync(build + 'selftest.wasm')) },
  };
}
let total = 0, gz = 0;
for (const m of Object.values(modules)) {
  const b = typeof m.contents === 'string' ? Buffer.from(m.contents) : Buffer.from(m.contents);
  total += b.length;
  gz += Number(execFileSync('sh', ['-c', 'gzip -9c | wc -c'], { input: b }).toString().trim());
}
console.log(`${mode}: ${(total / 1024).toFixed(0)} KiB (${(gz / 1024).toFixed(0)} KiB gzip)`);

const mf = new Miniflare({
  workers: [
    {
      config: {
        name: 'castellum',
        compatibilityDate: '2026-12-01',
        manifest: { mainModule: 'worker.mjs', modules },
      },
    },
  ],
});
let failed = 0;
const call = async (name) => {
  const t0 = performance.now();
  const text = await (await mf.dispatchFetch('http://castellum/?case=' + encodeURIComponent(name))).text();
  return [performance.now() - t0, text];
};
const stats = (t) => {
  const s = [...t].sort((a, b) => a - b);
  const at = (q) => s[Math.round((s.length - 1) * q)];
  return { median: at(0.5), p95: at(0.95) };
};
try {
  const list = await (await mf.dispatchFetch('http://castellum/?case=')).json();
  if (bench) {
    const names = list.cases.filter((n) => n.startsWith('bench-'));
    for (const n of ['empty', ...names]) await call(n); // warm-up, fixtures
    const te = [];
    for (let i = 0; i < runs; i++) te.push((await call('empty'))[0]);
    const empty = stats(te);
    console.log(`empty request: median ${empty.median.toFixed(2)} ms, p95 ${empty.p95.toFixed(2)} ms (${runs} runs)`);
    const out = { platform: `workerd (${mode})`, runs, empty };
    for (const n of names) {
      const t = [];
      for (let i = 0; i < runs; i++) {
        const [ms, text] = await call(n);
        if (!JSON.parse(text).ok) { failed++; console.log(`FAIL ${n}: ${text.slice(0, 200)}`); break; }
        t.push(ms - empty.median);
      }
      const r = stats(t);
      out[n] = { median: Number(r.median.toFixed(2)), p95: Number(r.p95.toFixed(2)) };
      console.log(`${n.padEnd(22)} median ${r.median.toFixed(2).padStart(8)} ms   p95 ${r.p95.toFixed(2).padStart(8)} ms`);
    }
    console.log('BENCH ' + JSON.stringify(out));
    list.cases = [];
  }
  for (const name of list.cases.filter((n) => !n.startsWith('bench-'))) {
    const [t, text] = await call(name);
    const ms = t.toFixed(0);
    let r;
    try { r = JSON.parse(text); } catch { r = { ok: false, error: text.slice(0, 300) }; }
    if (r.ok) {
      console.log(`ok    ${name.padEnd(17)} ${ms.padStart(5)} ms`);
    } else {
      failed++;
      console.log(`FAIL  ${name.padEnd(17)} ${ms.padStart(5)} ms  ${r.error}\n${r.stack ?? ''}`);
    }
  }
} finally {
  await mf.dispose();
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
