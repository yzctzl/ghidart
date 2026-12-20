// Only official stable metadata is fetched; no SDK archives, Ghidra binaries, or AI services.
const fs = require('node:fs');

const DART_MARKER = '<!-- ghidart-dart-stable-watch -->';
const DART_TARGET_KEY = 'ghidart-dart-stable-target';
const GHIDRA_MARKER = '<!-- ghidart-ghidra-release-watch -->';
const GHIDRA_TARGET_KEY = 'ghidart-ghidra-target';

function parseDartVersion(version) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`Expected a stable Dart version, got ${version}`);
  }
  return version.split('.').map(Number);
}

function parseGhidraTag(tag) {
  const match = /^Ghidra_(\d+(?:\.\d+)+)_build$/.exec(tag || '');
  if (!match) {
    throw new Error(`Expected an official Ghidra release tag, got ${tag}`);
  }
  return {
    version: match[1],
    parts: match[1].split('.').map(Number)
  };
}

function compareParts(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const x = a[i] || 0;
    const y = b[i] || 0;
    if (x !== y) return x > y ? 1 : -1;
  }
  return 0;
}

function targetMarker(key, target) {
  return `<!-- ${key}: ${target} -->`;
}

function issueCoversTarget(issue, key, targets) {
  const body = issue.body || '';
  const title = issue.title || '';
  for (const target of targets) {
    if (body.includes(targetMarker(key, target))) return true;
    // Recognize legacy closed issues created before target markers existed.
    if (title.endsWith(`→ ${target}`)) return true;
  }
  return false;
}

async function syncWatchIssue({
  github,
  repo,
  issues,
  marker,
  targetKey,
  targetIds,
  advanced,
  title,
  body
}) {
  const tracked = issues.filter(i => !i.pull_request && i.body?.includes(marker));
  const openIssue = tracked.find(i => i.state === 'open');
  if (!advanced) {
    if (openIssue) {
      await github.rest.issues.update({...repo, issue_number: openIssue.number, state: 'closed'});
      return 'closed';
    }
    return 'up-to-date';
  }
  if (openIssue) {
    if (openIssue.title !== title || openIssue.body !== body) {
      await github.rest.issues.update({...repo, issue_number: openIssue.number, title, body});
      return 'updated';
    }
    return 'unchanged';
  }
  // Never reopen a closed issue. Avoid creating duplicate issues if the latest
  // target was already covered by a closed tracking issue.
  const closedAlready = tracked.some(
    i => i.state === 'closed' && issueCoversTarget(i, targetKey, targetIds));
  if (closedAlready) {
    return 'already-closed';
  }
  await github.rest.issues.create({...repo, title, body});
  return 'created';
}

async function watchDart({github, repo, issues, baseline, fetchDartVersion}) {
  const latest = await fetchDartVersion();
  const cmp = compareParts(parseDartVersion(latest.version), parseDartVersion(baseline.dart_stable));
  if (cmp < 0) {
    throw new Error('Official Dart stable metadata is older than the validated baseline');
  }
  if (!/^[0-9a-f]{40}$/.test(latest.revision)) {
    throw new Error('Missing or malformed official Dart revision');
  }
  if (cmp === 0 && latest.revision !== baseline.dart_revision) {
    throw new Error('Dart stable version matches, but its revision differs from the validated baseline');
  }
  const advanced = cmp > 0;
  const summary = `Validated stable: **${baseline.dart_stable}**. ` +
    `Latest stable: **${latest.version}**. ` +
    (advanced ? 'Compatibility work is pending.' : 'No newer stable release.');
  const body = `${DART_MARKER}
${targetMarker(DART_TARGET_KEY, latest.version)}
${summary}

- Official revision: [${latest.revision}](https://github.com/dart-lang/sdk/commit/${latest.revision})
- [SDK changes](https://github.com/dart-lang/sdk/compare/${baseline.dart_stable}...${latest.version})
- [Official SDK archive](https://dart.dev/get-dart/archive)

Use the local \`ghidart-sdk-compatibility\` skill to advance from ${baseline.dart_stable} to ${latest.version}.
Review snapshot serialization plus ARM64/x64 codegen changes, then run normal/obfuscated acceptance and historical format-family regression. Record parsing, boundaries, character XREFs and native C delivery separately.

This is an update notice, not a compatibility failure or a successful acceptance. No SDK is downloaded and no agent is invoked. Advance \`.github/compatibility.json\` only after actual acceptance. Beta/dev are not monitored.
`;
  const title = `Dart stable compatibility: ${baseline.dart_stable} → ${latest.version}`;
  const action = await syncWatchIssue({
    github,
    repo,
    issues,
    marker: DART_MARKER,
    targetKey: DART_TARGET_KEY,
    targetIds: [latest.version],
    advanced,
    title,
    body
  });
  return {summary, action, baseline: baseline.dart_stable, latest: latest.version};
}

async function watchGhidra({github, repo, issues, baseline, fetchGhidraRelease}) {
  const latest = await fetchGhidraRelease();
  const baseParsed = parseGhidraTag(baseline.ghidra_tag);
  const latestParsed = parseGhidraTag(latest.tag_name);
  const cmp = compareParts(latestParsed.parts, baseParsed.parts);
  if (cmp < 0) {
    throw new Error(`Official Ghidra latest release (${latest.tag_name}) is older than the validated baseline (${baseline.ghidra_tag})`);
  }
  const assets = (latest.assets || []).filter(a => /^ghidra_.*_PUBLIC_\d+\.zip$/.test(a.name));
  if (assets.length !== 1) {
    throw new Error(`Expected one official Ghidra PUBLIC ZIP for ${latest.tag_name}, found ${assets.length}`);
  }
  const asset = assets[0];
  const advanced = cmp > 0;
  const summary = `Validated Ghidra: **${baseParsed.version}** (\`${baseline.ghidra_tag}\`). ` +
    `Latest official release: **${latestParsed.version}** (\`${latest.tag_name}\`). ` +
    (advanced ? 'Compatibility verification is pending.' : 'No newer official release.');
  const releaseUrl = latest.html_url || `https://github.com/NationalSecurityAgency/ghidra/releases/tag/${latest.tag_name}`;
  const body = `${GHIDRA_MARKER}
${targetMarker(GHIDRA_TARGET_KEY, latest.tag_name)}
${summary}

- Official release: [${latest.tag_name}](${releaseUrl})
- Official archive: \`${asset.name}\`
- [Ghidra changes](https://github.com/NationalSecurityAgency/ghidra/compare/${baseline.ghidra_tag}...${latest.tag_name})

Trigger the \`Build and release\` workflow manually with \`ghidra_tag: ${latest.tag_name}\` (or \`latest\`), and verify SLEIGH wrappers, compiler specs, Java API compatibility, and headless tests before updating \`ghidra_tag\` in \`.github/compatibility.json\`.

This is an update notice, not a compatibility failure or a successful acceptance. No Ghidra binary is downloaded and no agent is invoked. Pre-releases and drafts are not monitored.
`;
  const title = `Ghidra compatibility: ${baseParsed.version} → ${latestParsed.version}`;
  const action = await syncWatchIssue({
    github,
    repo,
    issues,
    marker: GHIDRA_MARKER,
    targetKey: GHIDRA_TARGET_KEY,
    targetIds: [latest.tag_name, latestParsed.version],
    advanced,
    title,
    body
  });
  return {summary, action, baseline: baseline.ghidra_tag, latest: latest.tag_name};
}

module.exports = async function ({
  github,
  context,
  core,
  baselinePath = '.github/compatibility.json',
  fetchDartVersion = async () => {
    const response = await fetch(
      'https://storage.googleapis.com/dart-archive/channels/stable/release/latest/VERSION',
      {signal: AbortSignal.timeout(30000)});
    if (!response.ok) throw new Error(`Dart metadata HTTP ${response.status}`);
    return response.json();
  },
  fetchGhidraRelease = async () => {
    const {data} = await github.rest.repos.getLatestRelease({
      owner: 'NationalSecurityAgency',
      repo: 'ghidra'
    });
    return data;
  }
}) {
  const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  const repo = context.repo;
  const issues = await github.paginate(github.rest.issues.listForRepo,
    {...repo, state: 'all', creator: 'github-actions[bot]', per_page: 100});

  const errors = [];
  let dart = null;
  let ghidra = null;
  try {
    dart = await watchDart({github, repo, issues, baseline, fetchDartVersion});
  } catch (err) {
    errors.push(`Dart: ${err.message}`);
  }
  try {
    ghidra = await watchGhidra({github, repo, issues, baseline, fetchGhidraRelease});
  } catch (err) {
    errors.push(`Ghidra: ${err.message}`);
  }

  let summary = core.summary;
  if (dart) {
    summary = summary
      .addHeading('Dart stable compatibility')
      .addRaw(`${dart.summary} (issue: ${dart.action})\n`);
  }
  if (ghidra) {
    summary = summary
      .addHeading('Ghidra release compatibility')
      .addRaw(`${ghidra.summary} (issue: ${ghidra.action})\n`);
  }
  if (errors.length) {
    summary = summary
      .addHeading('Upstream watch errors')
      .addRaw(errors.map(e => `- ${e}`).join('\n') + '\n');
  }
  await summary.write();
  if (errors.length) {
    throw new Error(errors.join('; '));
  }

  return {dart, ghidra};
};

module.exports.DART_MARKER = DART_MARKER;
module.exports.GHIDRA_MARKER = GHIDRA_MARKER;
module.exports.parseDartVersion = parseDartVersion;
module.exports.parseGhidraTag = parseGhidraTag;
module.exports.compareParts = compareParts;
