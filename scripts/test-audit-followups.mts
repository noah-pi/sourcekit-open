// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Audit follow-ups: the items the earlier audit passes left open.
 *
 *   1  the exhibit screen fetches no block header on open (tap only, two
 *      explorers, the receipt's own attested height, beacon checked)
 *   2  the manifest sheet reads the signing certificate from the verifier
 *      report, and shows the record's orgCredential only as its own claim
 *   3  the seal and time sheets list the post-quantum layer and a claimed
 *      beacon
 *   4  the anchor-list alert and detail line name a held list and the hash
 *   5  the beacon takes the tip height, then the block one below it
 *   6  the unused orgValue computations are gone
 *   7  dead code deleted (roster, the roster tier, the custody ladder, Shamir)
 *   8  the CI dependency-audit gate classifies advisories
 *
 * Run: npx tsx scripts/test-audit-followups.mts
 * Offline: every network call goes to an injected fetch.
 */
import * as fs from 'fs';
import Module from 'node:module';
import { refreshBeacon, resetBeaconForTests, currentBeacon, setBeaconEndpoint } from '../src/lib/beacon';
import { manifestCertRows, deriveTime, type ReportView } from '../src/components/detail/derive';
import type { AttestationRecord } from '../src/provenance/manifest';

// identityTrustList imports expo-file-system, which cannot load in Node:
// answer that one specifier from an in-memory stub (as test-audit-pki-time).
const memFiles = new Map<string, string>();
const fsStub = {
  documentDirectory: 'mem://',
  getInfoAsync: async (p: string) => ({ exists: memFiles.has(p) }),
  readAsStringAsync: async (p: string) => memFiles.get(p) ?? '',
  writeAsStringAsync: async (p: string, v: string) => { memFiles.set(p, v); },
};
const M = Module as unknown as { _load: (req: string, ...rest: unknown[]) => unknown };
const origLoad = M._load;
M._load = function (req: string, ...rest: unknown[]) {
  if (req === 'expo-file-system/legacy') return fsStub;
  return origLoad.call(this, req, ...rest);
};
const { anchorListUpdatedMessage, anchorListDetailLine, ANCHOR_LISTS } = await import('../src/lib/identityTrustList');

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail = ''): void {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failures.push(name); console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`); }
}
const root = new URL('..', import.meta.url);
const read = (p: string) => fs.readFileSync(new URL(p, root), 'utf8');
const exists = (p: string) => fs.existsSync(new URL(p, root));
/** Source with comments removed, so a check reads code and not prose. */
const code = (p: string) => read(p).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

// ---------------------------------------------------------------------------
// 1. The exhibit screen: no fetch on open.
// ---------------------------------------------------------------------------
{
  const asset = code('app/asset/[id].tsx');
  check('exhibit: fetchBlockHeader is neither imported nor called', !/\bfetchBlockHeader\b/.test(asset));
  check('exhibit: the only block fetch is fetchVerifiedBlockHeader', /fetchVerifiedBlockHeader\(h\)/.test(asset));
  // The fetch lives in checkBlocks, and checkBlocks runs only from a press.
  const fetchAt = asset.indexOf('fetchVerifiedBlockHeader(h)');
  const fnStart = asset.lastIndexOf('const checkBlocks = async', fetchAt);
  check('exhibit: the fetch sits inside checkBlocks', fnStart > 0 && asset.slice(fnStart, fetchAt).split('\n').length < 20);
  const calls = asset.match(/checkBlocks\(\)/g) ?? [];
  check('exhibit: checkBlocks is called only from onPress handlers',
    calls.length === 2 && (asset.match(/onPress=\{\(\) => void checkBlocks\(\)\}/g) ?? []).length === 2, String(calls.length));
  check('exhibit: the anchor height is the receipt\'s attested height, not the submission field',
    /r\.v!\.blockHeight/.test(asset) && !/conf\.s\.blockHeight/.test(asset) && !/s\.blockHeight/.test(asset));
  check('exhibit: beaconState gets verified hashes and the anchor height only when bound',
    /beaconState\(\s*record\.beacon,\s*verifiedBlockHashes,\s*otsView\?\.state === 'confirmed' && otsView\.binding === 'verified'/.test(asset));
  check('exhibit: the button names what it sends and to whom',
    asset.includes('Check the blocks · sends block numbers to mempool.space and blockstream.info'));
  check('exhibit: a stale tap cannot write onto a newer record (generation counter)',
    /chainCheckGen\.current \+= 1/.test(asset) && /if \(gen !== chainCheckGen\.current\) return;/.test(asset));
  const net = read('docs/NETWORK.md');
  const row6 = net.split('\n').find((l) => l.startsWith('| 6 |')) ?? '';
  check('NETWORK.md row 6: the known-gap note is gone and the exhibit is named as tap-only',
    !/Known gap/i.test(row6) && row6.includes('app/asset/[id].tsx') && /A tap only/.test(row6));
}

// ---------------------------------------------------------------------------
// 2. Manifest sheet certificate rows come from the report.
// ---------------------------------------------------------------------------
{
  const rec = (over: Partial<AttestationRecord> = {}): AttestationRecord =>
    ({ identity: { author: 'Ana Reporter', organization: 'Example News' }, ...over }) as unknown as AttestationRecord;
  const cert = (o: Partial<NonNullable<NonNullable<ReportView['c2pa']>['signerCert']>> = {}) => ({
    subjectCN: 'Device 7', subjectOrg: 'Example News', issuerCN: 'Example News CA', issuerOrg: 'Example News CA',
    serialHex: '0a0b', anchor: null, ...o,
  });
  const report = (c: ReturnType<typeof cert> | null, chain: { linksValid: boolean; checked?: boolean; length?: number } | null): ReportView =>
    ({ c2pa: { appAttest: { present: false, valid: false }, signerCert: c, certChain: chain } }) as ReportView;
  const val = (rows: ReturnType<typeof manifestCertRows>, label: string) => rows.find((r) => r[0] === label);

  const forged = rec({ orgCredential: { issuer: 'Associated Press Issuing CA', subject: 'Associated Press', serialHex: '01', notAfter: '2030-01-01' } });
  const selfSigned = report(cert({ issuerCN: 'Device 7', issuerOrg: null, subjectOrg: null }), { linksValid: true, checked: true, length: 1 });
  const rows = manifestCertRows(forged, selfSigned);
  check('manifest: a mirror naming AP over a self-signed leaf never reads "Chains to Associated Press"',
    !rows.some((r) => (r[1] ?? '').includes('Chains to Associated Press')), JSON.stringify(rows));
  check('manifest: the self-signed leaf reads as self-signed',
    val(rows, 'Certificate chain')?.[1] === 'Self-signed device certificate');
  check('manifest: the mirror is labelled as what the record says, and contradicted',
    val(rows, 'Organization credential')?.[2] === 'The record says; the certificate that signed the file disagrees');

  const holds = report(cert({ anchor: { name: 'IPTC Root' } }), { linksValid: true, checked: true, length: 2 });
  const agree = rec({ orgCredential: { issuer: 'Example News CA', subject: 'Example News', serialHex: '0a0b', notAfter: '2030-01-01' } });
  const r2 = manifestCertRows(agree, holds);
  check('manifest: a chain that holds names the certificate\'s issuer and its anchor',
    val(r2, 'Certificate chain')?.[1] === 'Chains to Example News CA' && /Anchored at IPTC Root/.test(val(r2, 'Certificate chain')?.[2] ?? ''));
  check('manifest: the certificate subject comes from the leaf', val(r2, 'Certificate subject')?.[1] === 'Example News');
  check('manifest: an agreeing mirror still reads as the record\'s word', val(r2, 'Organization credential')?.[2] === 'The record says; the certificate agrees');

  const broken = report(cert(), { linksValid: false, checked: true, length: 2 });
  check('manifest: a chain whose links fail never reads "Chains to"',
    !/Chains to/.test(val(manifestCertRows(agree, broken), 'Certificate chain')?.[1] ?? '') &&
    val(manifestCertRows(agree, broken), 'Certificate chain')?.[2] === 'The chain’s links do not verify');
  const none = manifestCertRows(agree, null);
  check('manifest: no report reads as not in this file, not as a chain', val(none, 'Certificate chain')?.[1] === null);
  check('manifest: without a report the mirror is not established',
    val(none, 'Organization credential')?.[2] === 'The record says; not established by a certificate chain');
  const loneLeaf = manifestCertRows(forged, report(cert(), { linksValid: true, checked: true, length: 1 }));
  check('manifest: a lone leaf naming another issuer is that certificate\'s word, not a chain and not self-signed',
    val(loneLeaf, 'Certificate chain')?.[1] === 'Names Example News CA as issuer' &&
    val(loneLeaf, 'Certificate chain')?.[2] === 'Only the signing certificate is in the file; there is no chain to check');
  const otherKey = { ...holds, c2pa: { ...holds.c2pa!, recordKeyMatchesLeaf: false } } as ReportView;
  check('manifest: a record signed by another key is said so',
    val(manifestCertRows(agree, otherKey), 'Certificate chain')?.[1] === 'Not the key the record was signed with');
  check('manifest: no mirror, no mirror row', !val(manifestCertRows(rec(), holds), 'Organization credential'));

  const mb = code('src/components/detail/ManifestBrowser.tsx');
  check('manifest: ManifestBrowser no longer reads orgCredential.issuer or .subject as fact',
    !/orgCredential\??\.(issuer|subject)/.test(mb));
  check('manifest: DetailBody passes the report to the sheet', /<ManifestSheet[^>]*report=\{report\}/.test(code('src/components/detail/DetailBody.tsx')));
  check('manifest: both screens pass the report into DetailBody',
    /report=\{reportView\}/.test(code('app/asset/[id].tsx')) && /report=\{report as unknown as ReportView \| null\}/.test(code('app/(tabs)/inspect.tsx')));
}

// ---------------------------------------------------------------------------
// 3. Seal and time sheets: post-quantum layer and a claimed beacon.
// ---------------------------------------------------------------------------
{
  const db = code('src/components/detail/DetailBody.tsx');
  check('sheets: the seal sheet renders seal.pq', /label="Post-quantum"/.test(db) && /seal\.pq\.state === 'tampered'/.test(db) && /seal\.pq\.detail/.test(db));
  check('sheets: the post-quantum fact is not stated over altered bytes (as the label row)', /!altered && seal\.pq && seal\.pq\.state !== 'none'/.test(db));
  check('sheets: the time sheet renders time.beaconClaim with both states',
    /time\.beaconClaim\.state === 'mismatch'/.test(db) &&
    db.includes('Named in the file, but the sealed hash cannot be that block') &&
    db.includes('Named in the file, not checked on this device'));
  check('sheets: DetailBody takes the derive views that carry pq and beaconClaim', /seal: SealView;/.test(db) && /time: TimeView;/.test(db));
  // The wording agrees with derive.ts, whose label rows say the same thing.
  const rec = { capturedAt: '2026-01-01T00:00:00Z', beacon: { chain: 'bitcoin', blockHash: 'ab'.repeat(32), blockHeight: 900000, observedAt: '', source: '', note: '' } } as unknown as AttestationRecord;
  const t = deriveTime(rec, null, null, null, 'claimed');
  check('sheets: deriveTime still hands the sheet a claimed beacon', t.beaconClaim?.height === 900000 && t.beaconClaim.state === 'unchecked');
  // The exhibit passes the receipt's binding: an unchecked anchor is the
  // receipt's word until the tap verifies it, never "Anchored".
  const otsRec = { capturedAt: '2026-01-01T00:00:00Z', ots: { digestHex: '', submissions: [] } } as unknown as AttestationRecord;
  const un = deriveTime(otsRec, null, { state: 'confirmed', height: 900100, binding: 'unchecked' });
  check('time: an unchecked anchor is a claim, not a met ledger bound',
    !un.established && un.ledger?.anchoredHeight === null && un.ledger?.pending === false &&
    un.anchorClaim?.state === 'unchecked' && un.checks.some((c) => c.detail === 'Names block 900,100, not checked on this device' && !c.met));
  const bad = deriveTime(otsRec, null, { state: 'confirmed', height: 900100, binding: 'failed' });
  check('time: a receipt that does not match its block says so', bad.anchorClaim?.state === 'mismatch' && !bad.established);
  const ok = deriveTime(otsRec, null, { state: 'confirmed', height: 900100, binding: 'verified' });
  check('time: a verified binding is the ledger bound', ok.established && ok.ledger?.anchoredHeight === 900100 && !ok.anchorClaim);
  check('sheets: the time sheet renders an anchor claim', db.includes('Named in the receipt, not checked on this device') && /time\.anchorClaim\.state === 'mismatch'/.test(db));
  check('exhibit: deriveTime gets the binding state', (code('app/asset/[id].tsx').match(/binding: otsView\.binding \?\? 'unchecked'/g) ?? []).length === 2);
}

// ---------------------------------------------------------------------------
// 4. Anchor-list alert and detail line.
// ---------------------------------------------------------------------------
{
  const list = ANCHOR_LISTS[0];
  const when = (iso: string) => iso.slice(0, 16);
  const held = { list, count: 12, fetchedAt: '2026-12-01T10:00:00.000Z', listSha256: 'ab'.repeat(32), pendingSince: '2026-12-08T09:00:00.000Z' };
  const plain = { ...held, pendingSince: null };
  const m = anchorListUpdatedMessage(held, when);
  check('anchors: the alert names a held list and the 24-hour hold', /held for 24 hours/.test(m) && m.includes('2026-12-08T09:00'), m);
  check('anchors: without a held list the alert says only what is in use', anchorListUpdatedMessage(plain, when) === `${list.name}: 12 anchors in use.`);
  const d = anchorListDetailLine(held, when);
  check('anchors: the detail line carries the list SHA-256 in full', d.includes(`list SHA-256 ${'ab'.repeat(32)}`), d);
  check('anchors: the detail line says until when a list is held', d.includes('held until 2026-12-09T09:00'), d);
  check('anchors: a list never fetched says so', anchorListDetailLine({ ...plain, fetchedAt: null, listSha256: null }, when) === `${list.name}: not fetched on this device yet.`);
  const cert = code('app/identity/certificate.tsx');
  check('anchors: the certificate screen uses both', /anchorListUpdatedMessage\(state\)/.test(cert) && /anchorListDetailLine\(a\)/.test(cert));
}

// ---------------------------------------------------------------------------
// 5. Beacon: tip height first, then the block one below it.
// ---------------------------------------------------------------------------
{
  resetBeaconForTests();
  const HASH = '00000000000000000001'.padEnd(64, 'c');
  const seen: string[] = [];
  const f = (async (url: string) => {
    seen.push(url);
    return { ok: true, text: async () => (url.endsWith('/api/blocks/tip/height') ? '900001\n' : url.endsWith('/api/block-height/900000') ? HASH.toUpperCase() : 'nope') };
  }) as unknown as typeof fetch;
  const got = await refreshBeacon(f, 1_800_000_000_000);
  check('beacon: records the block one below the tip', got?.blockHeight === 900000 && got.blockHash === HASH, JSON.stringify(got));
  check('beacon: asks for the height first, then the hash by height, nothing else',
    seen.length === 2 && seen[0] === 'https://mempool.space/api/blocks/tip/height' && seen[1] === 'https://mempool.space/api/block-height/900000', seen.join(' '));
  check('beacon: no tip/hash request (the racing pair is gone)', !seen.some((u) => u.includes('/tip/hash')));

  // A regression is refused before the hash is even asked for.
  const seen2: string[] = [];
  const back = (async (url: string) => { seen2.push(url); return { ok: true, text: async () => (url.endsWith('/tip/height') ? '899000' : HASH) }; }) as unknown as typeof fetch;
  check('beacon: a lower tip is refused without fetching a hash',
    (await refreshBeacon(back)) === null && currentBeacon()?.blockHeight === 900000 && !seen2.some((u) => u.includes('/block-height/')));

  // Shape failures at either step leave the cache alone.
  resetBeaconForTests();
  const genesis = (async (url: string) => ({ ok: true, text: async () => (url.endsWith('/tip/height') ? '0' : HASH) })) as unknown as typeof fetch;
  check('beacon: a tip of 0 has no block below it and is refused', (await refreshBeacon(genesis)) === null && currentBeacon() === null);
  const junkHeight = (async (url: string) => ({ ok: true, text: async () => (url.endsWith('/tip/height') ? '9e5' : HASH) })) as unknown as typeof fetch;
  check('beacon: a non-decimal height is refused', (await refreshBeacon(junkHeight)) === null);
  const junkHash = (async (url: string) => ({ ok: true, text: async () => (url.endsWith('/tip/height') ? '900001' : 'zz') })) as unknown as typeof fetch;
  check('beacon: a malformed hash is refused', (await refreshBeacon(junkHash)) === null && currentBeacon() === null);
  // A failing first endpoint falls through to the second.
  const firstDown = (async (url: string) => {
    if (url.startsWith('https://mempool.space')) return { ok: false, text: async () => '' };
    return { ok: true, text: async () => (url.endsWith('/tip/height') ? '900001' : HASH) };
  }) as unknown as typeof fetch;
  const fell = await refreshBeacon(firstDown);
  check('beacon: a failing endpoint falls through to the next', fell?.source === 'blockstream.info' && fell.blockHeight === 900000);
  setBeaconEndpoint(null);
  resetBeaconForTests();
}

// ---------------------------------------------------------------------------
// 6. Unused orgValue computations.
// ---------------------------------------------------------------------------
check('orgValue: gone from Inspect and the exhibit screen',
  !/\borgValue\b/.test(read('app/(tabs)/inspect.tsx')) && !/\borgValue\b/.test(read('app/asset/[id].tsx')));

// ---------------------------------------------------------------------------
// 7. Dead code.
// ---------------------------------------------------------------------------
{
  for (const f of ['src/lib/roster.ts', 'src/reader/verify/ladder.ts', 'src/lib/shamir.ts']) {
    check(`dead code: ${f} deleted`, !exists(f));
  }
  const walk = (dir: string): string[] => fs.readdirSync(new URL(dir, root), { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(`${dir}${e.name}/`) : /\.(ts|tsx|mts|js|mjs)$/.test(e.name) ? [`${dir}${e.name}`] : []);
  const files = [...walk('src/'), ...walk('app/'), ...walk('scripts/'), ...walk('archive/')].filter((f) => f !== 'scripts/test-audit-followups.mts');
  const importers = files.filter((f) => /from ['"][^'"]*(\/roster|verify\/ladder|\/shamir)['"]|req\(['"][^'"]*(roster|verify\/ladder|shamir)/.test(read(f)));
  check('dead code: nothing imports roster, the custody ladder or shamir', importers.length === 0, importers.join(', '));
  check('dead code: the roster tier is not a TrustTier', !/'roster'/.test(code('src/lib/trustProvider.ts')));
  const live = ['src/components/detail/derive.ts', 'src/lib/trustLadder.ts', 'app/asset/[id].tsx', 'app/(tabs)/inspect.tsx'];
  check('dead code: no live file handles a roster tier', live.every((f) => !/tier === 'roster'|\.roster\b/.test(code(f))));
  check('dead code: RungResult (the ladder\'s only type) is gone', !/RungResult/.test(read('src/reader/types.ts')));
  check('dead code: knip no longer lists the deleted files as entries', !/roster|shamir|verify\/ladder/.test(read('knip.json')));
}

// ---------------------------------------------------------------------------
// 8. The dependency-audit gate (this repo's own scripts/check-audit.mjs).
// ---------------------------------------------------------------------------
{
  const ci = read('.github/workflows/ci.yml');
  check('audit gate: CI runs the app audit gate', /run: node scripts\/check-audit\.mjs \./.test(ci));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
console.log('ALL AUDIT FOLLOW-UP TESTS PASSED');
