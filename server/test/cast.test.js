import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CAST, DEFAULT_VERTICAL, VERTICALS, buildRoster, fill, fillDeep, loadCast, unfilled, verticalFrom } from '../src/cast.js';
import { rawStory } from '../src/story.js';
import { buildDiagram, rawDiagram, DIAGRAM_NAMES } from '../src/diagramData.js';
import { buildStory } from '../src/story.js';
import { MOCK_TABLE } from '../src/mockTable.js';
import { runScenario, scenarioList } from '../src/scenarios.js';
import { scanHosts } from '../src/safety.js';
import { AIRLINE } from '../src/brand/airlineBrand.js';

test('there are four vertical packs, and every pack defines every token of every story text, diagram and scenario (a test fails on an undefined token)', () => {
  assert.deepEqual(Object.keys(VERTICALS), ['airlines', 'finance', 'health', 'retail']);
  const text = JSON.stringify([rawStory(), DIAGRAM_NAMES.map((n) => rawDiagram(n))]);
  for (const [v, cast] of Object.entries(VERTICALS)) { assert.deepEqual(unfilled(text, cast), [], v); assert.ok(scenarioList(cast).length === 7); }
  const keys = Object.keys(DEFAULT_CAST).sort();
  for (const [v, cast] of Object.entries(VERTICALS)) assert.deepEqual(Object.keys(cast).sort(), keys, `${v} has the same tokens as the default pack`);
});

test('an undefined token is reported and left visible, never replaced with something', () => {
  assert.deepEqual(unfilled('hello {{castBrand}} {{nope}} {{__proto__}} {{constructor}}', DEFAULT_CAST), ['nope', '__proto__', 'constructor']);
  assert.equal(fill('{{nope}} {{constructor}}', DEFAULT_CAST), '{{nope}} {{constructor}}');
  assert.equal(fill('{{castBrand}}', DEFAULT_CAST), AIRLINE.name);
  assert.equal(fill('{{castBrand}}', VERTICALS.finance), 'Fabrikam Bank', 'the older packs still render their own brand');
  assert.deepEqual(['health', 'retail'].map((v) => fill('{{castBrand}}', VERTICALS[v])), ['Contoso Health', 'Northwind Retail']);
});

test('fillDeep fills nested text and survives a deep structure', () => {
  assert.deepEqual(fillDeep({ a: ['{{castHost}}', { b: '{{castBrand}}' }], n: 3 }, DEFAULT_CAST), { a: [AIRLINE.host, { b: AIRLINE.name }], n: 3 });
  let deep = { v: '{{castBrand}}' }; for (let i = 0; i < 50000; i++) deep = { d: deep };
  assert.doesNotThrow(() => fillDeep(deep, DEFAULT_CAST));
});

test('the roster: five unique people, one of each oversight role and two users, in every vertical', () => {
  for (const [v, cast] of Object.entries(VERTICALS)) {
    const roster = buildRoster(cast); assert.equal(new Set(roster.map((p) => p.id)).size, 5, v);
    assert.deepEqual(roster.map((p) => p.role), ['user', 'user', 'admin', 'auditor', 'support']);
  }
});

test('the packs are synthetic: only .example hosts, no email, no real company', () => {
  const t = JSON.stringify(VERTICALS);
  assert.deepEqual(scanHosts(t), []);
  assert.ok(!/@|https?:/.test(t));
});

test('verticalFrom only accepts a known pack, including against object-key tricks', () => {
  assert.equal(verticalFrom('health'), 'health');
  for (const bad of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', undefined, null, 5, ['health'], {}, '']) assert.equal(verticalFrom(bad), 'airlines');
});

test('the default vertical is airlines (the shared airline brand), and an unknown or retired id falls back to it without a crash', () => {
  assert.equal(DEFAULT_VERTICAL, 'airlines');
  assert.equal(DEFAULT_CAST, VERTICALS.airlines);
  assert.equal(DEFAULT_CAST.castBrand, AIRLINE.name);
  assert.equal(loadCast(undefined).castBrand, AIRLINE.name, 'a fresh run with no config');
  for (const v of ['finance', 'health', 'retail']) assert.equal(verticalFrom(v), v, 'a saved config that names an older pack keeps working');
  assert.equal(verticalFrom('airline'), 'airlines');
  assert.equal(loadCast(undefined, 'nope').castBrand, AIRLINE.name);
});

test('the airline run carries no other brand and no finance, health or retail wording (story, diagrams, scenarios, tables, state, trail)', () => {
  const OTHER = /fabrikam|contoso|northwind|harbor|vellum|meridian|skyline|tessera|ledger|payments|refund|settlement|scoring|cards-api|reports-api|partner-gateway|maya\.chen|omar\.reyes|sam\.jones|lee\.park|ana\.silva/i;
  const cast = VERTICALS.airlines;
  const runs = scenarioList(cast).map((sc) => { const r = runScenario(cast, sc); return { steps: r.steps, events: r.events, state: r.state, audit: r.engine.s.audit }; });
  const rendered = JSON.stringify([buildStory(cast, 'airlines'), DIAGRAM_NAMES.map((n) => buildDiagram(cast, n)), scenarioList(cast), MOCK_TABLE.verticals.airlines, runs, cast]);
  assert.deepEqual(rendered.match(new RegExp(OTHER.source, 'gi')) || [], []);
  assert.ok(rendered.includes(AIRLINE.name));
  assert.match(JSON.stringify(MOCK_TABLE.verticals.finance), /ledger-api/, 'the finance pack still has its own wording');
});

test('customer.config.json: brand, host and the first user only; bad values are ignored', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'svl-cast-')); const f = path.join(dir, 'customer.config.json');
  const w = (cast) => fs.writeFileSync(f, JSON.stringify({ cast, token: 'x' }));
  try {
    w({ brand: 'Acme Corp', host: 'acme', user: 'sam.lee' });
    const c = loadCast(f, 'health');
    assert.deepEqual([c.castBrand, c.castHost, c.castUser], ['Acme Corp', 'acme', 'sam.lee']);
    assert.equal(c.castAdmin, VERTICALS.health.castAdmin, 'everything else is the pack\'s');
    w({ brand: 'x@y.com', host: 'a.b', user: 'Bad Name!' }); assert.deepEqual([loadCast(f).castBrand, loadCast(f).castHost, loadCast(f).castUser], [DEFAULT_CAST.castBrand, DEFAULT_CAST.castHost, DEFAULT_CAST.castUser]);
    w({ brand: 'https://evil.invalid', user: DEFAULT_CAST.castAdmin }); assert.equal(loadCast(f).castUser, DEFAULT_CAST.castUser, 'cannot collide with another person');
    w({ brand: 'Acme‮evil' }); assert.ok(!/‮/.test(loadCast(f).castBrand));
    fs.writeFileSync(f, 'not json'); assert.equal(loadCast(f).castBrand, DEFAULT_CAST.castBrand);
    assert.equal(loadCast('/nonexistent').castBrand, DEFAULT_CAST.castBrand);
    assert.equal(new Set(buildRoster({ ...DEFAULT_CAST, castUser: 'sam.lee' }).map((p) => p.id)).size, 5);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
