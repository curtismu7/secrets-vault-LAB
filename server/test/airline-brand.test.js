// The airline pack reads its name from the shared brand file (server/src/brand/, copied unchanged from AI-DEMO-Standalone),
// and no retired airline name (RETIRED_AIRLINE_NAMES: older brands, loyalty programme and hosts) shows anywhere in the rendered airline run or the generated files.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AIRLINE, RETIRED_AIRLINE_NAMES, findRetiredNames } from '../src/brand/airlineBrand.js';
import { DEFAULT_CAST, VERTICALS, loadCast } from '../src/cast.js';
import { buildStory, renderTalkTrackMarkdown } from '../src/story.js';
import { buildDiagram, DIAGRAM_NAMES } from '../src/diagramData.js';
import { MOCK_TABLE } from '../src/mockTable.js';
import { runScenario, scenarioList } from '../src/scenarios.js';
import { HELP_SECTIONS } from '../../web/src/helpContent.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

test('the airline pack takes its name and host from the shared brand file', () => {
  assert.equal(VERTICALS.airlines.castBrand, AIRLINE.name);
  assert.equal(VERTICALS.airlines.castHost, AIRLINE.host);
  assert.equal(VERTICALS.airlines.castOrg, `${AIRLINE.host}-org`);
  assert.ok(JSON.stringify(HELP_SECTIONS).includes(`the default is airlines (${AIRLINE.name})`));
});

test('customer.config.example.json (JSON, cannot import the brand) names the shared airline brand and host', () => {
  const ex = JSON.parse(fs.readFileSync(path.join(ROOT, 'customer.config.example.json'), 'utf8'));
  assert.deepEqual([ex.cast.brand, ex.cast.host], [AIRLINE.name, AIRLINE.host]);
  assert.ok(ex._readme.includes(`the default vertical is airlines: ${AIRLINE.name}`));
});

test('no retired airline name in the rendered airline run (story, talk track, diagrams, scenarios, Mock table, runs, help)', () => {
  const cast = VERTICALS.airlines;
  const runs = scenarioList(cast).map((sc) => { const r = runScenario(cast, sc); return { steps: r.steps, events: r.events, state: r.state, audit: r.engine.s.audit }; });
  const rendered = JSON.stringify([buildStory(cast, 'airlines'), renderTalkTrackMarkdown(cast), DIAGRAM_NAMES.map((n) => buildDiagram(cast, n)),
    scenarioList(cast), MOCK_TABLE.verticals.airlines, runs, cast, HELP_SECTIONS]);
  assert.deepEqual(findRetiredNames(rendered), []);
  assert.ok(rendered.includes(AIRLINE.name));
});

test('no retired airline name in the generated and shipped files (the vendored brand folders, which list the old names, are skipped by exact path)', () => {
  const skip = new Set([path.join(ROOT, 'server/src/brand'), path.join(ROOT, 'web/src/brand')]);
  const files = ['content-pack.json', 'docs/talk-track.md', 'docs/shelf-entry.json', 'server/src/mockTable.json', 'customer.config.example.json', 'README.md', 'CLAUDE.md'];
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (skip.has(p)) return [];
    return e.isDirectory() ? walk(p) : /\.(js|jsx|mjs|json)$/.test(e.name) ? [path.relative(ROOT, p)] : [];
  });
  for (const f of [...files, ...walk(path.join(ROOT, 'server/src')), ...walk(path.join(ROOT, 'web/src'))]) {
    assert.deepEqual(findRetiredNames(fs.readFileSync(path.join(ROOT, f), 'utf8')), [], f);
  }
});

test('a colleague\'s customer.config.json brand still wins, even an old name; an unknown vertical falls back to the airline', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'svl-brand-')); const f = path.join(dir, 'customer.config.json');
  try {
    fs.writeFileSync(f, JSON.stringify({ cast: { brand: RETIRED_AIRLINE_NAMES[0] } }));
    assert.equal(loadCast(f).castBrand, RETIRED_AIRLINE_NAMES[0]);
    assert.equal(loadCast(undefined, 'no-such-vertical').castBrand, AIRLINE.name);
    assert.equal(DEFAULT_CAST.castBrand, AIRLINE.name);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
