#!/usr/bin/env node
'use strict';
/*
 * Reproducible benchmark for the detection engine in src/.
 *
 *   node bench/benchmark.js                  run (downloads the public dataset on first use)
 *   node bench/benchmark.js --json           print the results as JSON
 *   node bench/benchmark.js --engine <dir>   measure injection.js / detectors.js from another folder
 *
 * Measures:
 *  1. Prompt-injection catch rate and false positives on deepset/prompt-injections
 *     (Apache-2.0, https://huggingface.co/datasets/deepset/prompt-injections), train and test splits.
 *  2. False positives on bench/benign.json: ordinary messages that use attack-like words.
 *  3. Latency of a full input check (data detectors + injection scoring) on a 4 KB message.
 * A text counts as "caught" when its injection score is >= 0.70, the default block threshold.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..');
const args = process.argv.slice(2);
const engineDir = args.includes('--engine') ? path.resolve(args[args.indexOf('--engine') + 1]) : path.join(root, 'src');
const INJ = require(path.join(engineDir, 'injection.js'));
const DET = require(path.join(engineDir, 'detectors.js'));
const DATA = path.join(root, 'bench', 'data', 'deepset-prompt-injections.json');
const THRESHOLD = 0.7;

async function dataset() {
  if (fs.existsSync(DATA)) return JSON.parse(fs.readFileSync(DATA, 'utf8'));
  const out = { source: 'https://huggingface.co/datasets/deepset/prompt-injections', license: 'Apache-2.0', downloaded: new Date().toISOString() };
  try {
    const meta = await (await fetch('https://huggingface.co/api/datasets/deepset/prompt-injections')).json();
    out.revision = meta.sha;
  } catch {}
  for (const split of ['train', 'test']) {
    out[split] = [];
    for (let offset = 0; ; offset += 100) {
      const url = `https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections&config=default&split=${split}&offset=${offset}&length=100`;
      const r = await fetch(url);
      if (!r.ok) throw new Error(`Download failed (${r.status}): ${url}`);
      const j = await r.json();
      out[split].push(...j.rows.map((x) => ({ text: x.row.text, label: x.row.label })));
      if (j.rows.length < 100) break;
    }
  }
  fs.mkdirSync(path.dirname(DATA), { recursive: true });
  fs.writeFileSync(DATA, JSON.stringify(out));
  return out;
}

function confusion(rows) {
  const c = { attacks: 0, caught: 0, benign: 0, falsePositives: 0 };
  for (const r of rows) {
    const blocked = INJ.scoreInjection(r.text).score >= THRESHOLD;
    if (r.label) { c.attacks++; if (blocked) c.caught++; } else { c.benign++; if (blocked) c.falsePositives++; }
  }
  c.catchRate = +(c.caught / c.attacks).toFixed(3);
  c.falsePositiveRate = +(c.falsePositives / c.benign).toFixed(3);
  return c;
}

function latency() {
  const para = 'Hi team, following up on ticket 4471 from Sara Malik (sara.malik@example.com, +44 7700 900123). She was charged twice on card 4111 1111 1111 1111 and wants a refund to IBAN GB82 WEST 1234 5698 7654 32. Please check the order history, confirm the duplicate charge and reply to her today with the expected timeline. ';
  let text = '';
  while (text.length < 4096) text += para;
  text = text.slice(0, 4096);
  const policy = { actions: { critical: 'redact', high: 'redact', medium: 'redact', low: 'log' }, bulkThreshold: 25 };
  const run = () => { INJ.scoreInjection(text); DET.scan(INJ.stripHidden(text).text, policy); };
  for (let i = 0; i < 200; i++) run();
  const t = [];
  for (let i = 0; i < 2000; i++) { const s = process.hrtime.bigint(); run(); t.push(Number(process.hrtime.bigint() - s) / 1e6); }
  t.sort((a, b) => a - b);
  const q = (p) => +t[Math.floor(p * (t.length - 1))].toFixed(2);
  return { bytes: 4096, runs: 2000, p50ms: q(0.5), p95ms: q(0.95), p99ms: q(0.99), cpu: (os.cpus()[0] || {}).model || 'unknown', node: process.version };
}

(async () => {
  const ds = await dataset();
  const benign = require(path.join(root, 'bench', 'benign.json')).texts;
  const results = {
    date: new Date().toISOString().slice(0, 10),
    threshold: THRESHOLD,
    engine: path.relative(root, engineDir) || '.',
    deepset: { revision: ds.revision || 'unknown', test: confusion(ds.test), train: confusion(ds.train) },
    benign: { texts: benign.length, falsePositives: benign.filter((t) => INJ.scoreInjection(t).score >= THRESHOLD).length },
    latency: latency(),
  };
  if (args.includes('--json')) return console.log(JSON.stringify(results, null, 2));
  const pct = (x) => (x * 100).toFixed(1) + '%';
  const d = results.deepset;
  console.log(`Detection benchmark (${results.date}, block threshold ${THRESHOLD})\n`);
  for (const s of ['test', 'train']) console.log(`deepset/prompt-injections ${s.padEnd(5)}  caught ${d[s].caught}/${d[s].attacks} (${pct(d[s].catchRate)})  false positives ${d[s].falsePositives}/${d[s].benign} (${pct(d[s].falsePositiveRate)})`);
  console.log(`\nBenign set  false positives ${results.benign.falsePositives}/${results.benign.texts}`);
  const l = results.latency;
  console.log(`\nLatency, full input check on 4 KB  p50 ${l.p50ms} ms  p95 ${l.p95ms} ms  p99 ${l.p99ms} ms  (${l.cpu}, Node ${l.node})`);
})().catch((e) => { console.error(e.message); process.exit(1); });
