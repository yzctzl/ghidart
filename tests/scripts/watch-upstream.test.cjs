const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const watch = require('../../.github/scripts/watch-upstream.cjs');
const checkIssue = require('../../.github/scripts/check-issue.cjs');

function makeEnv(baseline, initialIssues) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ghidart-watch-'));
  const baselinePath = path.join(dir, 'compatibility.json');
  fs.writeFileSync(baselinePath, JSON.stringify(baseline));

  const issues = initialIssues.map(i => ({...i}));
  const calls = {created: [], updated: []};
  const github = {
    paginate: async () => issues,
    rest: {
      issues: {
        listForRepo: 'listForRepo',
        create: async args => {
          calls.created.push(args);
          const created = {number: issues.length + 1, state: 'open', title: args.title, body: args.body};
          issues.push(created);
          return {data: created};
        },
        update: async args => {
          calls.updated.push(args);
          const target = issues.find(i => i.number === args.issue_number);
          if (args.title !== undefined) target.title = args.title;
          if (args.body !== undefined) target.body = args.body;
          if (args.state !== undefined) target.state = args.state;
          return {data: target};
        }
      }
    }
  };
  const summaryParts = [];
  const core = {
    summary: {
      addHeading(h) { summaryParts.push(`# ${h}`); return this; },
      addRaw(r) { summaryParts.push(r); return this; },
      async write() { return summaryParts.join('\n'); }
    }
  };
  const context = {repo: {owner: 'test', repo: 'ghidart'}};
  return {
    baselinePath, github, core, context, calls, issues,
    cleanup: () => fs.rmSync(dir, {recursive: true, force: true})
  };
}

const REV_A = 'a'.repeat(40);
const REV_B = 'b'.repeat(40);
const BASELINE = {
  dart_stable: '3.14.2',
  dart_revision: REV_A,
  ghidra_tag: 'Ghidra_12.2_build'
};
const GHIDRA_12_2 = {
  tag_name: 'Ghidra_12.2_build',
  html_url: 'https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build',
  assets: [{name: 'ghidra_12.2_PUBLIC_20261022.zip'}]
};
const GHIDRA_12_2_1 = {
  tag_name: 'Ghidra_12.2.1_build',
  html_url: 'https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2.1_build',
  assets: [{name: 'ghidra_12.2.1_PUBLIC_20261220.zip'}]
};

test('never reopens closed legacy Dart issue when a newer release arrives; opens a new issue', async () => {
  const env = makeEnv(BASELINE, [{
    number: 6,
    state: 'closed',
    title: 'Dart stable compatibility: 3.14.2 → 3.14.3',
    body: `${watch.DART_MARKER}\nValidated stable: **3.14.2**. Latest stable: **3.14.3**.`
  }]);
  try {
    const res = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.4', revision: REV_B}),
      fetchGhidraRelease: async () => GHIDRA_12_2
    });
    assert.equal(res.dart.action, 'created');
    assert.equal(res.ghidra.action, 'up-to-date');
    assert.equal(env.calls.updated.length, 0);
    assert.equal(env.calls.created.length, 1);
    assert.equal(env.calls.created[0].title, 'Dart stable compatibility: 3.14.2 → 3.14.4');
    assert.equal(env.issues[0].state, 'closed');
  } finally {
    env.cleanup();
  }
});

test('updates an open Dart issue in-place instead of creating a duplicate', async () => {
  const env = makeEnv(BASELINE, [{
    number: 7,
    state: 'open',
    title: 'Dart stable compatibility: 3.14.2 → 3.14.3',
    body: `${watch.DART_MARKER}\nold body`
  }]);
  try {
    const res = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.4', revision: REV_B}),
      fetchGhidraRelease: async () => GHIDRA_12_2
    });
    assert.equal(res.dart.action, 'updated');
    assert.equal(env.calls.created.length, 0);
    assert.equal(env.calls.updated.length, 1);
    assert.equal(env.calls.updated[0].issue_number, 7);
    assert.equal(env.calls.updated[0].state, undefined);
    assert.equal(env.calls.updated[0].title, 'Dart stable compatibility: 3.14.2 → 3.14.4');
  } finally {
    env.cleanup();
  }
});

test('does not reopen or duplicate when the current latest version was already closed', async () => {
  const env = makeEnv(BASELINE, [{
    number: 8,
    state: 'closed',
    title: 'Dart stable compatibility: 3.14.2 → 3.14.4',
    body: `${watch.DART_MARKER}\n<!-- ghidart-dart-stable-target: 3.14.4 -->\ndone`
  }]);
  try {
    const res = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.4', revision: REV_B}),
      fetchGhidraRelease: async () => GHIDRA_12_2
    });
    assert.equal(res.dart.action, 'already-closed');
    assert.equal(env.calls.created.length, 0);
    assert.equal(env.calls.updated.length, 0);
  } finally {
    env.cleanup();
  }
});

test('monitors Ghidra releases independently and handles 2-part vs 3-part versions', async () => {
  const env = makeEnv(BASELINE, []);
  try {
    const res = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.2', revision: REV_A}),
      fetchGhidraRelease: async () => GHIDRA_12_2_1
    });
    assert.equal(res.dart.action, 'up-to-date');
    assert.equal(res.ghidra.action, 'created');
    assert.equal(env.calls.created.length, 1);
    assert.equal(env.calls.created[0].title, 'Ghidra compatibility: 12.2 → 12.2.1');
    assert.match(env.calls.created[0].body, /ghidart-ghidra-release-watch/);
    assert.match(env.calls.created[0].body, /Ghidra_12\.2\.1_build/);

    // Second run with open issue is unchanged; closing it prevents reopening/duplication.
    const res2 = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.2', revision: REV_A}),
      fetchGhidraRelease: async () => GHIDRA_12_2_1
    });
    assert.equal(res2.ghidra.action, 'unchanged');

    env.issues[0].state = 'closed';
    const res3 = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.2', revision: REV_A}),
      fetchGhidraRelease: async () => GHIDRA_12_2_1
    });
    assert.equal(res3.ghidra.action, 'already-closed');
    assert.equal(env.calls.created.length, 1);
    assert.equal(env.calls.updated.length, 0);

    // Newer Ghidra 12.3 opens a brand new issue without reopening closed 12.2.1.
    const res4 = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.2', revision: REV_A}),
      fetchGhidraRelease: async () => ({
        tag_name: 'Ghidra_12.3_build',
        html_url: 'https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.3_build',
        assets: [{name: 'ghidra_12.3_PUBLIC_20270115.zip'}]
      })
    });
    assert.equal(res4.ghidra.action, 'created');
    assert.equal(env.calls.created.length, 2);
    assert.equal(env.calls.updated.length, 0);
    assert.equal(env.issues[0].state, 'closed');
  } finally {
    env.cleanup();
  }
});

test('closes an open issue once baseline catches up without touching closed issues', async () => {
  const env = makeEnv(BASELINE, [
    {number: 1, state: 'closed', title: 'old', body: watch.DART_MARKER},
    {number: 2, state: 'open', title: 'open', body: watch.DART_MARKER}
  ]);
  try {
    const res = await watch({
      ...env,
      fetchDartVersion: async () => ({version: '3.14.2', revision: REV_A}),
      fetchGhidraRelease: async () => GHIDRA_12_2
    });
    assert.equal(res.dart.action, 'closed');
    assert.equal(env.calls.updated.length, 1);
    assert.equal(env.calls.updated[0].issue_number, 2);
    assert.equal(env.calls.updated[0].state, 'closed');
  } finally {
    env.cleanup();
  }
});

test('check-issue exempts both Dart and Ghidra watch bot issues', async () => {
  let called = false;
  const github = {paginate: async () => { called = true; return []; }};
  for (const marker of [watch.DART_MARKER, watch.GHIDRA_MARKER]) {
    await checkIssue({
      github,
      context: {
        repo: {owner: 'test', repo: 'ghidart'},
        payload: {
          issue: {
            number: 99,
            state: 'open',
            user: {login: 'github-actions[bot]'},
            title: 'Notice',
            body: marker
          }
        }
      }
    });
  }
  assert.equal(called, false);
});
