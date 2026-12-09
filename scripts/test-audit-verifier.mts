// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Audit fix 5: adversarial regressions for the hand-rolled C2PA verifier.
 * Run: npx tsx scripts/test-audit-verifier.mts
 *
 * Every finding is a proof of concept against the live path
 * (verifyPhotoBytes / verifyVideoBytes, the functions Inspect reaches
 * through src/provenance/verifyFs.ts). Each was confirmed against the
 * verifier as of commit d5d3320 (before audit fix 5) and must stay closed:
 *
 *   F1  an UNREFERENCED c2pa.hash.bmff.v3 box, self-consistent over edited
 *       media, stood in for the claim's signed v2 binding → INTACT
 *   F2  shrink the manifest container inside a signed exclusion that merely
 *       COVERED it, and put a PNG chunk / JPEG segment in the freed room → INTACT
 *   F3  another person's genuine record inside a manifest whose leaf the strict
 *       certificate parser refuses → recordKeyMatchesLeaf null, not false
 *   F4  a second C2PA-uuid box or a second ftyp appended to an MP4 → INTACT
 *   F5  an mfra box appended to a monolithic MP4 (found by the fuzzer) → INTACT
 *   F6  resource exhaustion: an RSA key with a 32768-bit modulus and exponent
 *       held one verification 7.5 s (minutes at larger sizes); 40,000
 *       assertions took a second and grew quadratically; an x5chain/x5c
 *       entry that is a CBOR integer allocated that many zero bytes
 *   F7  unsigned payload hidden in the COSE unprotected header (a repeated
 *       `pad`, an ignored second x5chain, a key nested in sigTst2) while the
 *       report said "carries only defined entries, and its pad is zero-filled"
 *   F8  inputs that threw instead of returning a verdict (UNREADABLE in the
 *       app): a claim reference whose url is not a string (found by the
 *       fuzzer), and a signed record with a malformed deviceIntegrity block
 *       or a non-string app.version (found by the fuzzer's record campaign)
 *
 * Plus the parser invariants the fuzzer (scripts/fuzz-verifier.mts) checks
 * at random, pinned here deterministically: duplicate assertion labels,
 * hostile exclusion lists, hash downgrade, COSE alg/key confusion, embedded
 * payload, active-manifest selection, and that a PQ failure never moves the
 * classical verdict.
 */
import { p256 } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { decode as cborDecode, Encoder, Tag } from 'cbor-x';
import {
  makeSigner, params, signedJpeg, signedPng, signedMp4, signedFragmentedMp4, syntheticJpeg, openContainer, parseBoxes,
  serializeBoxes, findPath, superboxes, setLabel, graftBinding, bmffBox, pngChunk, app11Chain, resignHashData,
  buildSeeds, buildRecordSeeds, loadDerSeeds, runIteration, type JNode, type Signer, type Kind,
} from './fuzz-verifier.mjs';
import { verifyPhotoBytes, verifyVideoBytes } from '../archive/handrolled-verifier/verifyAsset';
import {
  buildC2paSegment, extractC2paStore, normalizeBmffExclusions, normalizeJsonBigints, parseManifest,
} from '../archive/handrolled-verifier/c2pa';
import { C2PA_UUID_BYTES } from '../archive/handrolled-verifier/bmff';
import { extractCaBx } from '../archive/handrolled-verifier/png';
import { verifyAppAttestAssertion } from '../archive/handrolled-verifier/verifyAppAttest';
import { buildSelfSignedCert } from '../src/lib/cert';
import { buildRecord } from '../src/provenance/manifest';
import { signRecord, sha256Hex } from '../src/lib/sign';
import { publicKeyFromCert, readTlv } from '../src/lib/x509';
import { bytesToBase64, bytesToHex, concatBytes, utf8ToBytes } from '../src/lib/bytes';

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail = ''): void {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failures.push(name); console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`); }
}

const cbor = new Encoder({ tagUint8Array: false, useRecords: false } as ConstructorParameters<typeof Encoder>[0]);
const E = (v: unknown): Uint8Array => new Uint8Array(cbor.encode(v));
const verify = (kind: Kind, b: Uint8Array) => (kind === 'mp4' ? verifyVideoBytes(b) : verifyPhotoBytes(b));
const u32 = (n: number) => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);

const A = await makeSigner('A');
const jpeg = await signedJpeg(A);
const jpegTsa = await signedJpeg(A, { tokens: true });
const png = await signedPng(A);
const mp4 = await signedMp4(A);
const frag = await signedFragmentedMp4(A);

console.log('\n— baselines —');
for (const [name, kind, b] of [['jpeg', 'jpeg', jpeg], ['jpeg+tsa', 'jpeg', jpegTsa], ['png', 'png', png], ['mp4', 'mp4', mp4], ['fragmented mp4', 'mp4', frag]] as const) {
  const r = await verify(kind, b);
  check(`genuine ${name} reads INTACT`, r.verdict === 'INTACT', r.verdict);
}

/** Rewrites the store inside a signed file; `edit` mutates the parsed JUMBF tree. */
function editStore(kind: Kind, file: Uint8Array, edit: (tree: JNode[]) => void, extra?: Uint8Array): Uint8Array {
  const c = openContainer(kind, file)!;
  const t = parseBoxes(c.store);
  edit(t);
  return c.rewrap(serializeBoxes(t), extra);
}

/** Rewrites the COSE_Sign1 array of the active manifest. */
function editCose(kind: Kind, file: Uint8Array, edit: (arr: unknown[]) => Uint8Array | void): Uint8Array {
  return editStore(kind, file, (t) => {
    const sig = findPath(t, ['c2pa', '*', 'c2pa.signature'])!;
    const decoded = cborDecode(sig.children![1].content) as Tag;
    const arr = decoded.value as unknown[];
    const out = edit(arr);
    sig.children![1] = { type: 'cbor', content: out ?? E(new Tag(arr, 18)), children: null };
  });
}

/**
 * Edits the COSE of a file that carries a pad (jpegTsa) and re-sizes the pad
 * so the store keeps its exact length: the exclusion still names the
 * container, so the edit under test is the only thing that changed.
 */
function sizedCose(base: Uint8Array, mk: (arr: unknown[], pad: number) => Uint8Array | void): Uint8Array {
  const origLen = openContainer('jpeg', base)!.store.length;
  for (let pad = 0; pad < 6000; pad++) {
    const out = editCose('jpeg', base, (arr) => {
      const a = structuredClone(arr);
      (a[1] as Record<string, unknown>).pad = new Uint8Array(pad);
      return mk(a, pad) ?? E(new Tag(a, 18));
    });
    if (openContainer('jpeg', out)!.store.length === origLen) return out;
  }
  throw new Error('no pad length restores the store size');
}

// ---------------------------------------------------------------------------
console.log('\n— F1: a binding box the claim does not reference never binds —');
{
  const v3 = graftBinding('mp4', mp4, 'c2pa.hash.bmff.v3', true)!;
  const r = await verifyVideoBytes(v3);
  check('F1 edited mp4 + unreferenced self-consistent hash.bmff.v3 box is not INTACT', r.verdict !== 'INTACT', r.verdict);
  const rf = await verifyVideoBytes(graftBinding('mp4', frag, 'c2pa.hash.bmff.v3', true)!);
  check('F1 same on a fragmented mp4', rf.verdict !== 'INTACT', rf.verdict);
  const v2 = await verifyVideoBytes(graftBinding('mp4', mp4, 'c2pa.hash.bmff.v2', true)!);
  check('F1 a second (duplicate-label) hash.bmff.v2 box is not INTACT', v2.verdict !== 'INTACT', v2.verdict);
  for (const [kind, b] of [['jpeg', jpeg], ['png', png]] as const) {
    const g = await verify(kind, graftBinding(kind, b, 'c2pa.hash.data', true)!);
    check(`F1 ${kind}: a second, self-consistent hash.data box over edited media is not INTACT`, g.verdict !== 'INTACT', g.verdict);
  }
}

// ---------------------------------------------------------------------------
console.log('\n— F2: the exclusion must be exactly the manifest container —');
{
  // The fixture labels its manifest 'verify:urn:uuid:<32 hex>'; an empty
  // label frees 48 bytes inside the signed exclusion, no signature needed.
  const shrink = (kind: Kind, file: Uint8Array, filler: (n: number) => Uint8Array): Uint8Array => {
    const c = openContainer(kind, file)!;
    const t = parseBoxes(c.store);
    const m = t[0].children!.find((x, i) => i > 0 && x.children)!;
    setLabel(m, '');
    const smaller = serializeBoxes(t);
    const freed = c.store.length - smaller.length;
    return c.rewrap(smaller, filler(freed));
  };
  const pngOut = shrink('png', png, (n) => pngChunk('tEXt', utf8ToBytes('Comment\0' + 'x'.repeat(n - 12 - 8))));
  check('F2 png: shrunk caBX + tEXt chunk keeps the exclusion span exactly', pngOut.length === png.length);
  const rp = await verifyPhotoBytes(pngOut);
  check('F2 png: a chunk inserted inside the signed exclusion is not INTACT', rp.verdict !== 'INTACT', rp.verdict);
  check('F2 png: … and reads as void binding, not tamper', rp.c2pa?.assetHashFailure === 'void-binding', String(rp.c2pa?.assetHashFailure));
  const jpegOut = shrink('jpeg', jpeg, (n) => concatBytes(new Uint8Array([0xff, 0xe1, ((n - 2) >> 8) & 0xff, (n - 2) & 0xff]), utf8ToBytes('Exif\0\0'), new Uint8Array(n - 10)));
  check('F2 jpeg: shrunk APP11 + APP1 segment keeps the length', jpegOut.length === jpeg.length);
  const rj = await verifyPhotoBytes(jpegOut);
  check('F2 jpeg: an APP1 segment inside the signed exclusion is not INTACT', rj.verdict !== 'INTACT', rj.verdict);
  // The signer's own declaration of a covering range is refused the same way.
  const cover = resignHashData('jpeg', jpeg, A, (span) => [{ start: span.start - 2, length: span.length + 10 }])!;
  const rc = await verifyPhotoBytes(cover.file);
  check('F2 a signed exclusion that covers more than the container is a void binding', rc.verdict === 'SIGNATURE_INVALID' && rc.c2pa?.assetHashFailure === 'void-binding', `${rc.verdict}/${rc.c2pa?.assetHashFailure}`);
  const exact = resignHashData('jpeg', jpeg, A, (span) => [{ start: span.start, length: span.length }])!;
  check('F2 control: the exact span re-signed reads INTACT', (await verifyPhotoBytes(exact.file)).verdict === 'INTACT');
}

// ---------------------------------------------------------------------------
console.log('\n— F3: a record is compared to the key that signed the claim —');
{
  const clean = syntheticJpeg();
  const victimPriv = sha256(utf8ToBytes('victim'));
  const victimPub = p256.getPublicKey(victimPriv, false);
  const victimSign = async (d: Uint8Array) => p256.sign(d, victimPriv, { lowS: true }).toDERRawBytes();
  const rec = buildRecord({
    assetSha256: sha256Hex(clean), assetBytes: clean.length, mime: 'image/jpeg', kind: 'photo',
    capturedAt: '2026-01-01T00:00:00Z', appVersion: '0.26.0', deviceModel: 'iPhone 15 Pro', platform: 'ios',
    identity: { author: 'Victim', organization: null },
    context: { location: 'redacted', headingDeg: null, pressureHPa: null, altitudeM: null, motion: null },
    publicKeyBase64: bytesToBase64(victimPub), fingerprint: bytesToHex(sha256(victimPub)),
  });
  const genuine = await signRecord(rec, victimSign);
  // The thief's certificate: readable key, but an outer signature algorithm
  // (ecdsa-with-SHA224) the strict parser refuses.
  const cert = new Uint8Array(await buildSelfSignedCert(A.pub, A.sign, new Date('2026-01-01T00:00:00Z')));
  const outer = readTlv(cert, 0);
  const tbs = readTlv(outer.content, 0);
  const algId = readTlv(outer.content, tbs.next);
  const oid = readTlv(algId.content, 0);
  const oidEnd = oid.content.byteOffset - cert.byteOffset + oid.content.length;
  check('F3 fixture: outer algorithm is ecdsa-with-SHA256', bytesToHex(oid.content) === '2a8648ce3d040302');
  cert[oidEnd - 1] = 0x01;
  check('F3 fixture: the light SPKI read still finds the EC key', publicKeyFromCert(cert)?.kind === 'ec');
  const seg = await buildC2paSegment({
    appName: 'Source Kit/0.26.0', mime: 'image/jpeg', title: 't.jpg', instanceId: 'xmp:iid:' + 'cd'.repeat(16),
    telemetry: genuine as unknown as Record<string, unknown>, signDigest: A.sign, certChain: [cert], cleanFileSha256: sha256(clean),
  }, 2);
  const r = await verifyPhotoBytes(concatBytes(clean.subarray(0, 2), seg, clean.subarray(2)));
  check('F3 a lifted record under a strict-unparseable leaf reads recordKeyMatchesLeaf === false (was null)', r.c2pa?.recordKeyMatchesLeaf === false, String(r.c2pa?.recordKeyMatchesLeaf));
  check('F3 … and the report says the record came from a different key', r.checksPerformed.some((l) => /DIFFERENT key/.test(l)));
}

// ---------------------------------------------------------------------------
console.log('\n— F4/F5: stray boxes under the mandatory BMFF exclusions —');
{
  const c2paUuid = bmffBox('uuid', C2PA_UUID_BYTES, new Uint8Array(4), utf8ToBytes('manifest'), new Uint8Array(9));
  const r4 = await verifyVideoBytes(concatBytes(mp4, c2paUuid));
  check('F4 a second C2PA-uuid box appended is not INTACT', r4.verdict !== 'INTACT', r4.verdict);
  const merkle = bmffBox('uuid', C2PA_UUID_BYTES, new Uint8Array(4), utf8ToBytes('merkle'), new Uint8Array(9));
  check('F4 a stray C2PA-uuid "merkle" box is not INTACT', (await verifyVideoBytes(concatBytes(mp4, merkle))).verdict !== 'INTACT');
  const ftyp2 = bmffBox('ftyp', utf8ToBytes('evil'), new Uint8Array(8));
  check('F4 a second ftyp appended is not INTACT', (await verifyVideoBytes(concatBytes(mp4, ftyp2))).verdict !== 'INTACT');

  const mfra = bmffBox('mfra', new Uint8Array(8));
  const r5 = await verifyVideoBytes(concatBytes(mp4, mfra));
  check('F5 an mfra appended to a monolithic mp4 is not INTACT', r5.verdict !== 'INTACT', r5.verdict);
  check('F5 … void binding, not tamper', r5.c2pa?.assetHashFailure === 'void-binding', String(r5.c2pa?.assetHashFailure));
  // A fragmented file's single trailing mfra stays spec-exempt.
  const edited = new Uint8Array(frag);
  edited[edited.length - 20] ^= 0x01; // inside the trailing mfra's tfra
  check('F5 control: editing the trailing mfra of a fragmented mp4 stays INTACT (spec exclusion)', (await verifyVideoBytes(edited)).verdict === 'INTACT');
  check('F5 fragmented mp4 with a second mfra is not INTACT', (await verifyVideoBytes(concatBytes(frag, mfra))).verdict !== 'INTACT');
  check('F5 fragmented mp4 with a box after its mfra is not INTACT', (await verifyVideoBytes(concatBytes(frag, bmffBox('free', new Uint8Array(4))))).verdict !== 'INTACT');
}

// ---------------------------------------------------------------------------
console.log('\n— F6: resource exhaustion —');
{
  // A DER certificate around an arbitrary RSA public key. Only the SPKI matters.
  const der = (tag: number, ...content: Uint8Array[]): Uint8Array => {
    const body = concatBytes(...content);
    const n = body.length;
    const len = n < 0x80 ? new Uint8Array([n]) : n < 0x100 ? new Uint8Array([0x81, n]) : n < 0x10000 ? new Uint8Array([0x82, n >> 8, n & 0xff]) : new Uint8Array([0x83, n >> 16, (n >> 8) & 0xff, n & 0xff]);
    return concatBytes(new Uint8Array([tag]), len, body);
  };
  const bigIntBytes = (x: bigint) => { let h = x.toString(16); if (h.length % 2) h = '0' + h; if (parseInt(h[0], 16) >= 8) h = '00' + h; return Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16))); };
  const rsaCert = (n: bigint, e: bigint) => {
    const oid = (hex: string) => der(0x06, Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16))));
    const name = der(0x30, der(0x31, der(0x30, oid('550403'), der(0x0c, utf8ToBytes('big')))));
    const sigAlg = der(0x30, oid('2a864886f70d01010b'), new Uint8Array([0x05, 0x00]));
    const spki = der(0x30, der(0x30, oid('2a864886f70d010101'), new Uint8Array([0x05, 0x00])), der(0x03, new Uint8Array([0]), der(0x30, der(0x02, bigIntBytes(n)), der(0x02, bigIntBytes(e)))));
    const validity = der(0x30, der(0x17, utf8ToBytes('250101000000Z')), der(0x17, utf8ToBytes('300101000000Z')));
    const tbs = der(0x30, der(0xa0, der(0x02, new Uint8Array([2]))), der(0x02, new Uint8Array([1])), sigAlg, name, validity, name, spki);
    return der(0x30, tbs, sigAlg, der(0x03, new Uint8Array([0]), new Uint8Array(16)));
  };
  const bits = 32768;
  const big = rsaCert((1n << BigInt(bits)) - 159n, (1n << BigInt(bits - 1)) + 1n);
  check('F6 an RSA key above 16384 bits / a 32-bit exponent is refused at the SPKI', publicKeyFromCert(big) === null);
  const normal = rsaCert((1n << 4095n) + 1234567n, 65537n);
  check('F6 control: a 4096-bit key with e = 65537 still reads', publicKeyFromCert(normal)?.kind === 'rsa');
  const out = editCose('jpeg', jpeg, (arr) => {
    const k = bits / 8;
    return E(new Tag([E({ 1: -37, 33: [big] }), arr[1], null, new Uint8Array(k).fill(1)], 18));
  });
  let t0 = Date.now();
  const r = await verifyPhotoBytes(out);
  const ms = Date.now() - t0;
  check(`F6 a PS256 manifest naming that key verifies in bounded time (${ms} ms, was ~7500)`, ms < 1500, String(ms));
  check('F6 … and is not INTACT', r.verdict !== 'INTACT', r.verdict);

  // Quadratic label bookkeeping.
  const many = editStore('jpeg', jpeg, (t) => {
    const a = findPath(t, ['c2pa', '*', 'c2pa.assertions'])!;
    for (let i = 0; i < 80_000; i++) {
      const label = utf8ToBytes('x' + (i >> 1));
      const jumd = concatBytes(new Uint8Array(16), new Uint8Array([3]), label, new Uint8Array([0]));
      a.children!.push({ type: 'jumb', content: new Uint8Array(0), children: [{ type: 'jumd', content: jumd, children: null }] });
    }
  });
  t0 = Date.now();
  const rm = await verifyPhotoBytes(many);
  const msMany = Date.now() - t0;
  check(`F6 80,000 duplicated assertions verify in linear time (${msMany} ms, was ~4000)`, msMany < 2000, String(msMany));
  check('F6 … and duplicated labels are not INTACT', rm.verdict !== 'INTACT', rm.verdict);

  // A CBOR integer where a certificate belongs.
  const bomb = editCose('jpeg', jpeg, (arr) => E(new Tag([E({ 1: -7, 33: [2_000_000_000] }), arr[1], null, arr[3]], 18)));
  t0 = Date.now();
  const rb = await verifyPhotoBytes(bomb);
  check(`F6 x5chain: [2000000000] is refused (${Date.now() - t0} ms)`, Date.now() - t0 < 1000 && rb.verdict === 'SIGNATURE_INVALID', rb.verdict);
  // Before the fix this 3 KB file made the parser allocate 2 GB per entry.
  const ab0 = process.memoryUsage().arrayBuffers;
  const parsedBomb = parseManifest(extractC2paStore(bomb)!.payload);
  check('F6 … the parser refuses it without allocating (was 2 GB per integer)', parsedBomb === null && process.memoryUsage().arrayBuffers - ab0 < 50e6);
  const attest = E({ fmt: 'apple-appattest', attStmt: { x5c: [2_000_000_000, 2_000_000_000] }, authData: new Uint8Array(64) });
  t0 = Date.now();
  const aa = verifyAppAttestAssertion({ format: 'exhibit-app-attest/2', attestationBase64: bytesToBase64(attest), challengeBase64: 'AA==', boundFingerprint: '00' }, A.pub);
  check(`F6 App Attest x5c: [2000000000, …] fails cleanly (${Date.now() - t0} ms)`, !aa.valid && Date.now() - t0 < 1000, aa.reason ?? '');
}

// ---------------------------------------------------------------------------
console.log('\n— F7: the COSE unprotected header cannot hide payload —');
{
  const hidden = utf8ToBytes('HIDDEN PAYLOAD AFTER SIGNING '.repeat(4));
  const sized = (mk: (arr: unknown[], pad: number) => Uint8Array | void) => sizedCose(jpegTsa, mk);
  const unprotectedLines = (lines: string[]) => lines.filter((l) => /unprotected header/.test(l));
  const base = await verifyPhotoBytes(jpegTsa);
  check('F7 control: the genuine header reads clean', unprotectedLines(base.checksPerformed).some((l) => /only defined entries/.test(l)));

  const dupPad = sized((arr) => {
    const u = arr[1] as Record<string, unknown>;
    const entries = Object.entries(u);
    const parts: Uint8Array[] = [new Uint8Array([0xa0 + entries.length + 1]), E('pad'), E(hidden)];
    for (const [k, v] of entries) parts.push(E(k), E(v));
    return concatBytes(new Uint8Array([0xd2, 0x84]), E(arr[0]), ...parts, E(arr[2]), E(arr[3]));
  });
  const r1 = await verifyPhotoBytes(dupPad);
  check('F7 fixture: a repeated pad key keeps the file INTACT (media untouched)', r1.verdict === 'INTACT', r1.verdict);
  check('F7 a repeated pad (junk first, zeros last) is reported', unprotectedLines(r1.checksPerformed).some((l) => /repeats an entry name \(pad\)/.test(l)), JSON.stringify(unprotectedLines(r1.checksPerformed)));
  check('F7 … and the "only defined entries" line is gone', !unprotectedLines(r1.checksPerformed).some((l) => /only defined entries/.test(l)));

  const x5 = sized((arr) => { (arr[1] as Record<string, unknown>).x5chain = [hidden]; });
  const r2 = await verifyPhotoBytes(x5);
  check('F7 an unprotected x5chain beside the protected one is reported', unprotectedLines(r2.checksPerformed).some((l) => /second x5chain/.test(l)), JSON.stringify(unprotectedLines(r2.checksPerformed)));
  const nested = sized((arr) => { (arr[1] as Record<string, Record<string, unknown>>).sigTst2.note = hidden; });
  const r3 = await verifyPhotoBytes(nested);
  check('F7 a key nested inside sigTst2 is reported', unprotectedLines(r3.checksPerformed).some((l) => /sigTst2\.note/.test(l)), JSON.stringify(unprotectedLines(r3.checksPerformed)));
}

// ---------------------------------------------------------------------------
console.log('\n— parser invariants —');
{
  // Duplicate assertion labels: a modified telemetry copy placed FIRST.
  const dup = editStore('jpeg', jpeg, (t) => {
    const a = findPath(t, ['c2pa', '*', 'c2pa.assertions'])!;
    const i = a.children!.findIndex((c) => superboxes([c])[0]?.path[0] === 'com.verify.telemetry');
    const copy = structuredClone(a.children![i]);
    copy.children![1].content = utf8ToBytes(JSON.stringify({ note: 'forged', n: 2 }));
    a.children!.splice(1, 0, copy);
  });
  const rd = await verifyPhotoBytes(dup);
  check('a repeated assertion label fails the assertion cross-check', rd.verdict === 'SIGNATURE_INVALID' && rd.c2pa?.claimAssertionsMatch === false, rd.verdict);

  // Found by the fuzzer: a claim reference whose url is not a string threw
  // out of verifyManifest (url.match is not a function) — no verdict at all.
  for (const bad of [42, new Uint8Array(4), { x: 1 }, ['self#jumbf=c2pa.assertions/c2pa.hash.data']]) {
    const hostileClaim = editStore('jpeg', jpeg, (t) => {
      const claimNode = findPath(t, ['c2pa', '*', 'c2pa.claim'])!;
      const claim = cborDecode(claimNode.children![1].content) as { assertions: { url: unknown }[] };
      claim.assertions[0].url = bad;
      claimNode.children![1] = { type: 'cbor', content: E(claim), children: null };
    });
    let verdict: string;
    try { verdict = (await verifyPhotoBytes(hostileClaim)).verdict; } catch (e) { verdict = 'THREW ' + (e as Error).message; }
    check(`a claim reference url of type ${Array.isArray(bad) ? 'array' : bad instanceof Uint8Array ? 'bytes' : typeof bad} yields a verdict, not a throw`, verdict === 'SIGNATURE_INVALID', verdict);
  }

  // A signed record whose deviceIntegrity block is malformed threw out of
  // c2paReport (isAttestationRecord does not shape-check it, and anyone can
  // sign a record with their own key).
  {
    const clean = syntheticJpeg();
    const shapes: [string, Record<string, unknown>][] = [
      ['deviceIntegrity {}', { deviceIntegrity: {} }],
      ['deviceIntegrity with non-array lists', { deviceIntegrity: { jailbreakIndicators: 3, runtimeInstrumentation: {} } }],
      // Found by the fuzzer's record campaign: compareAppVersion(v.trim()).
      ['app.version a number', { app: { name: 'Source Kit', version: 26 } }],
    ];
    for (const [shapeName, patch] of shapes) {
      const rec = buildRecord({
        assetSha256: sha256Hex(clean), assetBytes: clean.length, mime: 'image/jpeg', kind: 'photo',
        capturedAt: '2026-01-01T00:00:00Z', appVersion: '0.26.0', deviceModel: 'x', platform: 'ios',
        identity: { author: null, organization: null },
        context: { location: 'redacted', headingDeg: null, pressureHPa: null, altitudeM: null, motion: null },
        publicKeyBase64: bytesToBase64(A.pub), fingerprint: bytesToHex(sha256(A.pub)),
      });
      Object.assign(rec as unknown as Record<string, unknown>, patch);
      const signedRec = await signRecord(rec, A.sign);
      const seg = await buildC2paSegment({
        appName: 'x', mime: 'image/jpeg', title: 't', instanceId: 'xmp:iid:' + 'ef'.repeat(16),
        telemetry: signedRec as unknown as Record<string, unknown>, signDigest: A.sign, certChain: [A.cert], cleanFileSha256: sha256(clean),
      }, 2);
      let verdict: string;
      try { verdict = (await verifyPhotoBytes(concatBytes(clean.subarray(0, 2), seg, clean.subarray(2)))).verdict; } catch (e) { verdict = 'THREW ' + (e as Error).message; }
      check(`a signed record with ${shapeName} yields a verdict, not a throw`, !verdict.startsWith('THREW'), verdict);
    }
  }

  // An assertion labelled __proto__ is an entry, not a prototype swap.
  const proto = editStore('jpeg', jpeg, (t) => {
    const a = findPath(t, ['c2pa', '*', 'c2pa.assertions'])!;
    const copy = structuredClone(a.children![1]);
    setLabel(copy, '__proto__');
    a.children!.push(copy);
  });
  const pm = parseManifest(extractC2paStore(proto)!.payload)!;
  check('an assertion labelled __proto__ does not replace the hash map\'s prototype', Object.getPrototypeOf(pm.assertionHashes) === null && pm.assertionHashes['__proto__'] instanceof Uint8Array);
  const jsonProto = normalizeJsonBigints(JSON.parse('{"__proto__":{"beacon":1},"a":1}')) as Record<string, unknown>;
  check('a JSON "__proto__" key stays data (no inherited fields)', Object.getPrototypeOf(jsonProto) === Object.prototype && (jsonProto as { beacon?: unknown }).beacon === undefined);

  // Hostile c2pa.hash.data exclusion lists, signed by the signer.
  const hostile: [string, (s: { start: number; length: number }, n: number) => unknown[]][] = [
    ['overlapping', (s) => [{ start: s.start, length: s.length }, { start: s.start + 5, length: 10 }]],
    ['out of range', (s, n) => [{ start: s.start, length: s.length }, { start: n - 4, length: 50 }]],
    ['duplicated span', (s) => [{ start: s.start, length: s.length }, { start: s.start, length: s.length }]],
    ['fractional', (s) => [{ start: s.start + 0.5, length: s.length }]],
    ['bigint', (s) => [{ start: BigInt(s.start), length: BigInt(s.length) }]],
    ['2^53 + 2 length', (s) => [{ start: s.start, length: 2 ** 53 + 2 }]],
    ['whole file', (_s, n) => [{ start: 0, length: n }]],
    ['empty list', () => []],
    ['strings', (s) => [{ start: String(s.start), length: String(s.length) }]],
  ];
  for (const [name, mk] of hostile) {
    const b = resignHashData('jpeg', jpeg, A, mk)!;
    let verdict: string;
    try { verdict = (await verifyPhotoBytes(b.file)).verdict; } catch (e) { verdict = 'THREW ' + (e as Error).message; }
    check(`hash.data exclusions ${name}: SIGNATURE_INVALID (void), never INTACT, never a throw`, verdict === 'SIGNATURE_INVALID', verdict);
  }
  // A signer-declared extra exclusion is honored, and only there.
  const extra = resignHashData('jpeg', jpeg, A, (s, n) => [{ start: s.start, length: s.length }, { start: n - 10, length: 4 }])!;
  check('control: an extra declared exclusion reads INTACT', (await verifyPhotoBytes(extra.file)).verdict === 'INTACT');
  const inside = new Uint8Array(extra.file); inside[inside.length - 8] ^= 1;
  check('… a byte inside it may change (signer\'s declaration)', (await verifyPhotoBytes(inside)).verdict === 'INTACT');
  const beside = new Uint8Array(extra.file); beside[beside.length - 5] ^= 1;
  check('… the byte just past it may not', (await verifyPhotoBytes(beside)).verdict === 'CONTENT_MODIFIED');
  const before = new Uint8Array(extra.file); before[before.length - 11] ^= 1;
  check('… nor the byte just before it', (await verifyPhotoBytes(before)).verdict === 'CONTENT_MODIFIED');

  // Hash downgrade: anything but sha256 is a void binding.
  for (const alg of ['sha1', 'SHA256', 'md5']) {
    const b = resignHashData('jpeg', jpeg, A, (s) => [{ start: s.start, length: s.length }], { alg })!;
    const v = (await verifyPhotoBytes(b.file)).verdict;
    check(`hash.data alg "${alg}" is never INTACT`, v !== 'INTACT', v);
  }

  // BMFF exclusion fields the walker does not implement narrow, never widen.
  check('bmff exclusion with subset → malformed', normalizeBmffExclusions([{ xpath: '/uuid', subset: [{ offset: 0, length: 4 }] }]) === null);
  check('bmff exclusion with version/flags → malformed', normalizeBmffExclusions([{ xpath: '/uuid', version: 1 }]) === null && normalizeBmffExclusions([{ xpath: '/uuid', flags: new Uint8Array(3) }]) === null);
  check('bmff exclusion with explicit nulls (c2pa-rs) → accepted', normalizeBmffExclusions([{ xpath: '/uuid', length: null, subset: null, version: null, flags: null, data: null }])?.length === 1);
  check('bmff exclusion with bigint / negative / fractional length → malformed',
    normalizeBmffExclusions([{ xpath: '/uuid', length: 5n }]) === null && normalizeBmffExclusions([{ xpath: '/uuid', length: -1 }]) === null && normalizeBmffExclusions([{ xpath: '/uuid', length: 1.5 }]) === null);
  check('bmff exclusion data with a negative offset → malformed', normalizeBmffExclusions([{ xpath: '/uuid', data: [{ offset: -8, value: C2PA_UUID_BYTES }] }]) === null);

  // COSE algorithm / key-type confusion and the detached payload.
  const protectedWith = (arr: unknown[], alg: unknown) => {
    const chain = (cborDecode(arr[0] as Uint8Array) as Record<string, unknown>)['33'];
    arr[0] = E(new Map<number, unknown>([[1, alg], [33, chain]]));
  };
  const ps = await verifyPhotoBytes(sizedCose(jpegTsa, (arr) => { protectedWith(arr, -37); }));
  check('PS256 declared over an EC key is UNSUPPORTED (signature unchecked), never INTACT', ps.verdict === 'UNSUPPORTED' && ps.checks.signatureValid === null, ps.verdict);
  const textAlg = await verifyPhotoBytes(sizedCose(jpegTsa, (arr) => { protectedWith(arr, 'ES256'); }));
  check('a text "ES256" alg label is UNSUPPORTED, never INTACT', textAlg.verdict === 'UNSUPPORTED', textAlg.verdict);
  const es384 = await verifyPhotoBytes(sizedCose(jpegTsa, (arr) => { protectedWith(arr, -35); }));
  check('ES384 declared over a P-256 key is not INTACT', es384.verdict !== 'INTACT', es384.verdict);
  const embedded = await verifyPhotoBytes(sizedCose(jpegTsa, (arr) => { arr[2] = new Uint8Array(4); }));
  check('a COSE payload that is not detached (nil) is SIGNATURE_INVALID', embedded.verdict === 'SIGNATURE_INVALID', embedded.verdict);
  const sigFlip = await verifyPhotoBytes(sizedCose(jpegTsa, (arr) => { const sg = new Uint8Array(arr[3] as Uint8Array); sg[5] ^= 1; arr[3] = sg; }));
  check('control: one flipped signature bit is SIGNATURE_INVALID', sigFlip.verdict === 'SIGNATURE_INVALID', sigFlip.verdict);

  // Active manifest: the LAST manifest in the store. An attacker's manifest
  // placed before the genuine one changes nothing; one placed after is
  // verified (and fails: it was never signed for this file).
  const prepend = editStore('jpeg', jpeg, (t) => { const m = t[0].children!.find((x, i) => i > 0 && x.children)!; const fake = structuredClone(m); setLabel(fake, 'fake'); t[0].children!.splice(1, 0, fake); });
  const append = editStore('jpeg', jpeg, (t) => { const m = t[0].children!.find((x, i) => i > 0 && x.children)!; const fake = structuredClone(m); setLabel(fake, 'fake'); const s = findPath([fake], ['fake', 'c2pa.signature'])!; s.children![1].content = new Uint8Array(s.children![1].content).fill(0, 20, 40); t[0].children!.push(fake); });
  check('a manifest inserted BEFORE the active one: store grows, binding no longer exact → not INTACT', (await verifyPhotoBytes(prepend)).verdict !== 'INTACT');
  check('a broken manifest appended AFTER (now the active one) is not INTACT', (await verifyPhotoBytes(append)).verdict !== 'INTACT');

  // A second C2PA store in the same JPEG is hashed media, never ignored.
  const s0 = extractC2paStore(jpeg)!;
  const twoStores = concatBytes(jpeg.subarray(0, s0.segmentStart + s0.segmentLength), app11Chain(s0.payload, 0x0212), jpeg.subarray(s0.segmentStart + s0.segmentLength));
  check('a second C2PA APP11 store is not INTACT', (await verifyPhotoBytes(twoStores)).verdict !== 'INTACT');
  // PNG: a second caBX chunk likewise.
  const c0 = extractCaBx(png)!;
  const twoPng = concatBytes(png.subarray(0, c0.chunkStart + c0.chunkLength), pngChunk('caBX', c0.store), png.subarray(c0.chunkStart + c0.chunkLength));
  check('a second caBX chunk is not INTACT', (await verifyPhotoBytes(twoPng)).verdict !== 'INTACT');

  // Truncated jumd: a description box shorter than its fixed fields.
  const shortJumd = editStore('jpeg', jpeg, (t) => { const m = t[0].children!.find((x, i) => i > 0 && x.children)!; m.children![0].content = m.children![0].content.subarray(0, 10); });
  check('a manifest whose jumd is shorter than uuid + toggle is not INTACT', (await verifyPhotoBytes(shortJumd)).verdict !== 'INTACT');
}

// ---------------------------------------------------------------------------
console.log('\n— invariant: a PQ failure never flips the classical verdict —');
{
  // A junk claim-layer PQ entry (well-shaped, signature garbage) in the
  // unprotected header, the store size held by the pad: the PQ layer fails,
  // the classical verdict stands.
  const { PQ_ALG, PQ_SIZES } = await import('../src/lib/pq');
  // A base whose unprotected header reserves room: a 4 KB placeholder token
  // the edit swaps for the PQ entry.
  const clean = syntheticJpeg();
  const roomy = concatBytes(clean.subarray(0, 2), await buildC2paSegment({
    ...params(A, 'image/jpeg', sha256(clean)), fetchTimestamp: async () => [new Uint8Array(4000).fill(0x30)],
  }, 2), clean.subarray(2));
  check('PQ fixture: the roomy base reads INTACT', (await verifyPhotoBytes(roomy)).verdict === 'INTACT');
  const withPq = sizedCose(roomy, (arr) => {
    const u = arr[1] as Record<string, Record<string, unknown>>;
    u.sigTst2.tstTokens = [];
    (u as Record<string, unknown>).verifyPq = { alg: PQ_ALG, fp: 'ab'.repeat(32), sig: new Uint8Array(PQ_SIZES.signature).fill(7) };
  });
  const r = await verifyPhotoBytes(withPq);
  check('a failing claim-layer PQ entry leaves the classical verdict INTACT', r.verdict === 'INTACT', r.verdict);
  check('… and the PQ failure is still reported', r.c2pa?.pq?.claim?.present === true && r.c2pa?.pq?.claim?.signatureValid === false);
}

// ---------------------------------------------------------------------------
console.log('\n— the fuzzer, deterministically —');
{
  const seeds = await buildSeeds(A);
  const der = loadDerSeeds();
  const rec = await buildRecordSeeds(A);
  const findings: string[] = [];
  const t0 = Date.now();
  for (let i = 0; i < 400; i++) {
    const out = await runIteration(0x5eed, i, seeds, A as Signer, der, rec);
    if (out.finding) findings.push(out.finding);
  }
  check(`400 fuzz iterations (seed 0x5eed, all five campaigns) yield no finding (${Date.now() - t0} ms)`, findings.length === 0, findings.slice(0, 3).join(' | '));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.log(`  FAIL ${f}`);
  process.exit(1);
}
console.log('ALL VERIFIER AUDIT TESTS PASSED');
