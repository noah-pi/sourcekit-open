// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Audit regressions for the PKI and time code: block headers (fix 7), the
 * beacon (fix 6), RFC 3161 signed attributes (fix 15), the IPTC anchor list
 * (fix 16), and the adversarial findings in x509.ts and ots.ts.
 *
 * Run: npx tsx scripts/test-audit-pki-time.mts
 * Offline: every network call goes to an injected fetch; nothing leaves.
 * Tokens and certificates are built here with a small DER writer and real
 * P-256 signatures, so each negative case is rejected by the check it
 * names, not by the parser.
 */
import * as fs from 'fs';
import { sha256 } from '@noble/hashes/sha256';
import { sha1 } from '@noble/hashes/sha1';
import { sha512 } from '@noble/hashes/sha2';
import { p256 } from '@noble/curves/p256';
import { parseCertificate, readTlv, tlvChildren, verifyChain } from '../src/lib/x509';
import { verifyTimestampToken } from '../src/lib/rfc3161';
import { pinnedTsaFor } from '../src/lib/tsaTrustList';
import {
  blockHashHex, verifyBlockHeader, fetchVerifiedBlockHeader, fetchBlockHeader, blockHashMeetsFloor,
  targetFromBits, MAX_TARGET, minDifficultyAt,
} from '../src/lib/otsClient';
import { beaconState } from '../src/lib/beacon';
import { buildPendingReceipt, parseOtsReceipt, verifyOtsReceipt, OTS_MAGIC } from '../src/lib/ots';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes, bytesToBase64 } from '../src/lib/bytes';
import Module from 'node:module';

// identityTrustList imports expo-file-system, which cannot load in Node.
// tsx loads that .ts file as CommonJS, so answer that one specifier from
// an in-memory stub at require time, then import the module dynamically.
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
const { decideAnchorUpdate, parseAnchorList, refreshDue, refreshIdentityAnchors, anchorListFor, ANCHOR_HOLD_MS } =
  await import('../src/lib/identityTrustList');

const fx = (name: string): Uint8Array =>
  new Uint8Array(fs.readFileSync(new URL(`../tests/fixtures/${name}`, import.meta.url)));

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail = ''): void {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failures.push(name); console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`); }
}

// ---------------------------------------------------------------------------
// A minimal DER writer.
// ---------------------------------------------------------------------------
function len(n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n]);
  const b: number[] = [];
  while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return new Uint8Array([0x80 | b.length, ...b]);
}
const tlv = (tag: number, ...parts: Uint8Array[]): Uint8Array => {
  const body = concatBytes(...parts);
  return concatBytes(new Uint8Array([tag]), len(body.length), body);
};
const seq = (...p: Uint8Array[]) => tlv(0x30, ...p);
const set = (...p: Uint8Array[]) => tlv(0x31, ...p);
const oid = (hex: string) => tlv(0x06, hexToBytes(hex));
const int = (n: number) => tlv(0x02, new Uint8Array([n]));
const octet = (b: Uint8Array) => tlv(0x04, b);
const bool = (v: boolean) => tlv(0x01, new Uint8Array([v ? 0xff : 0]));
const utf8 = (s: string) => tlv(0x0c, utf8ToBytes(s));
const gtime = (s: string) => tlv(0x18, utf8ToBytes(s));
const ctx = (n: number, ...p: Uint8Array[]) => tlv(0xa0 | n, ...p);
const name = (cn: string) => seq(set(seq(oid('550403'), utf8(cn))));

const OID_ECDSA_SHA256 = '2a8648ce3d040302';
const OID_SHA256 = '608648016503040201';
const OID_SHA512 = '608648016503040203';
const OID_TSTINFO = '2a864886f70d0109100104';
const OID_DATA = '2a864886f70d010701';
const OID_CT = '2a864886f70d010903';
const OID_MD = '2a864886f70d010904';
const OID_ESS1 = '2a864886f70d010910020c';
const OID_ESS2 = '2a864886f70d010910022f';
const EKU_TS = '2b06010505070308';

interface Key { priv: Uint8Array; spki: Uint8Array }
function newKey(): Key {
  const priv = p256.utils.randomPrivateKey();
  const pub = p256.getPublicKey(priv, false);
  const spki = seq(seq(oid('2a8648ce3d0201'), oid('2a8648ce3d030107')), tlv(0x03, new Uint8Array([0]), pub));
  return { priv, spki };
}
const ecdsa = (priv: Uint8Array, msg: Uint8Array) =>
  p256.sign(sha256(msg), priv, { prehash: false }).toDERRawBytes();

interface CertSpec {
  serial: number;
  issuer: Uint8Array;  // full Name TLV
  subject: Uint8Array; // full Name TLV
  spki: Uint8Array;    // full SPKI TLV (may be copied from a real cert)
  signer: Uint8Array;  // P-256 private key that signs this cert
  ca?: boolean;
  eku?: string;
  skid?: Uint8Array;
  extraExt?: Uint8Array[];
}
function makeCert(c: CertSpec): Uint8Array {
  const exts: Uint8Array[] = [];
  if (c.ca) exts.push(seq(oid('551d13'), bool(true), octet(seq(bool(true)))));
  if (c.eku) exts.push(seq(oid('551d25'), bool(true), octet(seq(oid(c.eku)))));
  if (c.skid) exts.push(seq(oid('551d0e'), octet(octet(c.skid))));
  for (const e of c.extraExt ?? []) exts.push(e);
  const tbs = seq(
    ctx(0, int(2)),
    int(c.serial),
    seq(oid(OID_ECDSA_SHA256)),
    c.issuer,
    seq(gtime('20200101000000Z'), gtime('20400101000000Z')),
    c.subject,
    c.spki,
    ...(exts.length ? [ctx(3, seq(...exts))] : []),
  );
  return seq(tbs, seq(oid(OID_ECDSA_SHA256)), tlv(0x03, new Uint8Array([0]), ecdsa(c.signer, tbs)));
}

const attr = (oidHex: string, ...values: Uint8Array[]) => seq(oid(oidHex), set(...values));

interface TokenSpec {
  message: Uint8Array;
  signerKey: Uint8Array;
  signerCert: Uint8Array;
  certs: Uint8Array[];
  genTime?: string;
  /** Override the signed attributes; receives the defaults' building blocks. */
  attrs?: (d: { ct: Uint8Array; md: Uint8Array; ess1: Uint8Array; ess2: Uint8Array; tstDigest: Uint8Array }) => Uint8Array[];
  sidSki?: Uint8Array;
}
function makeToken(t: TokenSpec): Uint8Array {
  const tst = seq(
    int(1), oid('2a0304'),
    seq(seq(oid(OID_SHA256)), octet(sha256(t.message))),
    int(7), gtime(t.genTime ?? '20260601120000Z'),
  );
  const signer = parseCertificate(t.signerCert);
  const tstDigest = sha256(tst);
  const issuerSerial = seq(seq(ctx(4, signer.issuerRaw)), tlv(0x02, signer.serial));
  const d = {
    ct: attr(OID_CT, oid(OID_TSTINFO)),
    md: attr(OID_MD, octet(tstDigest)),
    ess1: attr(OID_ESS1, seq(seq(seq(octet(sha1(t.signerCert)), issuerSerial)))),
    ess2: attr(OID_ESS2, seq(seq(seq(octet(sha256(t.signerCert)), issuerSerial)))),
    tstDigest,
  };
  const attrs = t.attrs ? t.attrs(d) : [d.ct, d.md, d.ess2];
  const signedSet = set(...attrs);
  const sig = ecdsa(t.signerKey, signedSet);
  const signedAttrs = concatBytes(new Uint8Array([0xa0]), signedSet.subarray(1));
  const sid = t.sidSki
    ? tlv(0x80, t.sidSki)
    : seq(signer.issuerRaw, tlv(0x02, signer.serial));
  const si = seq(int(t.sidSki ? 3 : 1), sid, seq(oid(OID_SHA256)), signedAttrs, seq(oid(OID_ECDSA_SHA256)), octet(sig));
  const sd = seq(
    int(3), set(seq(oid(OID_SHA256))),
    seq(oid(OID_TSTINFO), ctx(0, octet(tst))),
    ctx(0, ...t.certs),
    set(si),
  );
  return seq(oid('2a864886f70d010702'), ctx(0, sd));
}

// ---------------------------------------------------------------------------
console.log('\n— fix 7: block headers are checked, not believed —');
// ---------------------------------------------------------------------------
const GENESIS_HEADER = hexToBytes(
  '0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c',
);
const GENESIS_HASH = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
const BLOCK1_HEADER = hexToBytes(
  '010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299',
);
const BLOCK1_HASH = '00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048';
{
  check('header: SHA-256d of the genesis header, byte-reversed, is the genesis hash', blockHashHex(GENESIS_HEADER) === GENESIS_HASH, blockHashHex(GENESIS_HEADER));
  check('header: block 1 hashes to its well-known hash', blockHashHex(BLOCK1_HEADER) === BLOCK1_HASH);
  check('header: genesis verifies at height 0', verifyBlockHeader(GENESIS_HEADER, GENESIS_HASH, 0).ok);
  check('header: block 1 verifies at height 1 (explorer hash in upper case is accepted)', verifyBlockHeader(BLOCK1_HEADER, BLOCK1_HASH.toUpperCase(), 1).ok);
  const notReversed = bytesToHex(sha256(sha256(GENESIS_HEADER)));
  check('header: the un-reversed digest is not the hash (byte order matters)', !verifyBlockHeader(GENESIS_HEADER, notReversed, 0).ok);
  const tweaked = GENESIS_HEADER.slice(); tweaked[79] ^= 1;
  const r1 = verifyBlockHeader(tweaked, GENESIS_HASH, 0);
  check('header: a header that does not hash to the named hash is refused', !r1.ok && /does not hash/.test(r1.reason));
  const r2 = verifyBlockHeader(tweaked, blockHashHex(tweaked), 0);
  check('header: a self-consistent header without proof of work is refused', !r2.ok && /proof-of-work/.test(r2.reason), r2.ok ? '' : r2.reason);
  const r3 = verifyBlockHeader(GENESIS_HEADER, GENESIS_HASH, 800_000);
  check('header: difficulty-1 work is refused at a modern height (floor)', !r3.ok && /difficulty is below/.test(r3.reason), r3.ok ? '' : r3.reason);
  const easy = GENESIS_HEADER.slice(); easy[72] = 0xff; easy[73] = 0xff; easy[74] = 0x7f; easy[75] = 0x20; // bits 0x207fffff (regtest)
  const r4 = verifyBlockHeader(easy, blockHashHex(easy), 0);
  check('header: a target easier than difficulty 1 is refused', !r4.ok && /impossible difficulty/.test(r4.reason), r4.ok ? '' : r4.reason);
  check('header: wrong length refused', !verifyBlockHeader(GENESIS_HEADER.subarray(0, 79), GENESIS_HASH, 0).ok);
  check('bits: 0x1d00ffff is the difficulty-1 target', targetFromBits(0x1d00ffff) === MAX_TARGET);
  check('bits: negative (sign bit) and zero-mantissa encodings are invalid', targetFromBits(0x1d80ffff) === null && targetFromBits(0x1d000000) === null);
  check('floor: monotone and 1 below 400,000', minDifficultyAt(0) === 1n && minDifficultyAt(399_999) === 1n && minDifficultyAt(800_000) > minDifficultyAt(600_000));
  check('floor: the genesis hash meets height 0 and fails height 800,000', blockHashMeetsFloor(GENESIS_HASH, 0) && !blockHashMeetsFloor(GENESIS_HASH, 800_000));
  check('floor: an invented hash meets nothing', !blockHashMeetsFloor('ab'.repeat(32), 0) && !blockHashMeetsFloor('zz', 0));
}
{
  type Route = Record<string, string | null>;
  const mk = (routes: Route, hits: string[] = []) =>
    (async (url: string) => {
      hits.push(url);
      const body = routes[url];
      if (body === undefined || body === null) return { ok: false, status: 503, text: async () => '' };
      return { ok: true, status: 200, text: async () => body };
    }) as unknown as typeof fetch;
  const A = 'https://a.example/api';
  const B = 'https://b.example/api';
  const good: Route = {
    [`${A}/block-height/1`]: BLOCK1_HASH, [`${B}/block-height/1`]: BLOCK1_HASH + '\n',
    [`${A}/block/${BLOCK1_HASH}/header`]: bytesToHex(BLOCK1_HEADER), [`${B}/block/${BLOCK1_HASH}/header`]: bytesToHex(BLOCK1_HEADER),
  };
  const hits: string[] = [];
  const ok = await fetchVerifiedBlockHeader(1, [A, B], mk(good, hits));
  check('fetch: two agreeing sources and a valid header verify', ok.ok && ok.hashHex === BLOCK1_HASH && ok.sources === 2);
  check('fetch: both sources were asked for the height', hits.includes(`${A}/block-height/1`) && hits.includes(`${B}/block-height/1`));
  const dis = await fetchVerifiedBlockHeader(1, [A, B], mk({ ...good, [`${B}/block-height/1`]: GENESIS_HASH }));
  check('fetch: sources that disagree leave it unchecked', !dis.ok && dis.reason === 'disagree');
  const down = await fetchVerifiedBlockHeader(1, [A, B], mk({ ...good, [`${B}/block-height/1`]: null }));
  check('fetch: one source down is unreachable, never a one-source pass', !down.ok && down.reason === 'unreachable');
  const lie = await fetchVerifiedBlockHeader(1, [A, B], mk({ ...good, [`${A}/block/${BLOCK1_HASH}/header`]: bytesToHex(GENESIS_HEADER), [`${B}/block/${BLOCK1_HASH}/header`]: bytesToHex(GENESIS_HEADER) }));
  check('fetch: a header that is not the agreed block is invalid', !lie.ok && lie.reason === 'invalid');
  const firstLies = await fetchVerifiedBlockHeader(1, [A, B], mk({ ...good, [`${A}/block/${BLOCK1_HASH}/header`]: bytesToHex(GENESIS_HEADER) }));
  check('fetch: one bad header is skipped and the other source\'s verified header is used', firstLies.ok);
  const both = await fetchVerifiedBlockHeader(1, [A, B], mk({
    [`${A}/block-height/1`]: 'ab'.repeat(32), [`${B}/block-height/1`]: 'ab'.repeat(32),
    [`${A}/block/${'ab'.repeat(32)}/header`]: bytesToHex(BLOCK1_HEADER), [`${B}/block/${'ab'.repeat(32)}/header`]: bytesToHex(BLOCK1_HEADER),
  }));
  check('fetch: two colluding sources still cannot pass a header that does not hash to their answer', !both.ok && both.reason === 'invalid');
  check('fetch: an absurd height is refused without a request', (await fetchVerifiedBlockHeader(-1, [A, B], mk({}, []))).ok === false);
  check('fetchBlockHeader: returns the verified bytes or null', (await fetchBlockHeader(1, [A, B], mk(good))) !== null && (await fetchBlockHeader(1, [A, B], mk({ ...good, [`${B}/block-height/1`]: GENESIS_HASH }))) === null);
  const thrower = (async () => { throw new Error('offline'); }) as unknown as typeof fetch;
  check('fetch: a throwing fetch is unreachable, never a throw', (await fetchVerifiedBlockHeader(1, [A, B], thrower)).ok === false);
}

// ---------------------------------------------------------------------------
console.log('\n— fix 6: a beacon is met only against a verified header —');
// ---------------------------------------------------------------------------
{
  const H = 850_000;
  const real = '0000000000000000000' + '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5'.slice(0, 45);
  const other = '0000000000000000000' + 'f'.repeat(45);
  const b = { blockHash: real, blockHeight: H };
  check('beacon: shaped hash with plausible work, nothing fetched → claimed', beaconState(b, {}) === 'claimed');
  check('beacon: no beacon → null', beaconState(null, {}) === null);
  check('beacon: equal to the verified hash at that height → checked', beaconState(b, { [H]: real }) === 'checked');
  check('beacon: a verified header names a different hash → contradicted', beaconState(b, { [H]: other }) === 'contradicted');
  check('beacon: a verified header at ANOTHER height says nothing → claimed', beaconState(b, { [H + 1]: other }) === 'claimed');
  check('beacon: an invented hash without proof of work → contradicted, even offline', beaconState({ blockHash: 'ab'.repeat(32), blockHeight: H }, {}) === 'contradicted');
  check('beacon: malformed → contradicted', beaconState({ blockHash: 'xyz', blockHeight: H }, {}) === 'contradicted' && beaconState({ blockHash: real, blockHeight: 1.5 }, {}) === 'contradicted');
  check('beacon: at or after the verified anchor block → contradicted', beaconState(b, { [H]: real }, H) === 'contradicted' && beaconState(b, {}, H - 10) === 'contradicted');
  check('beacon: before the verified anchor block → still needs its own header', beaconState(b, {}, H + 3) === 'claimed' && beaconState(b, { [H]: real }, H + 3) === 'checked');
  check('beacon: genesis hash claimed at a modern height fails the floor', beaconState({ blockHash: GENESIS_HASH, blockHeight: H }, {}) === 'contradicted');
}

// ---------------------------------------------------------------------------
console.log('\n— ots.ts: bounded op walk —');
// ---------------------------------------------------------------------------
{
  const digest = sha256(utf8ToBytes('payload'));
  const pending = buildPendingReceipt(digest, 'https://a.pool.opentimestamps.org');
  check('ots: a calendar-shaped pending receipt still parses', parseOtsReceipt(pending)?.attestations[0]?.kind === 'pending');
  const ops: number[] = [];
  for (let i = 0; i < 5000; i++) ops.push(0xf0, 0x01, 0x41); // append(1 byte) × 5000
  const hostile = concatBytes(OTS_MAGIC, new Uint8Array([0x01, 0x08]), digest, new Uint8Array(ops), pending.subarray(OTS_MAGIC.length + 2 + 32));
  const t0 = Date.now();
  check('ots: a receipt whose message outgrows 4096 bytes is refused', parseOtsReceipt(hostile) === null);
  check('ots: …and refused fast', Date.now() - t0 < 1000, `${Date.now() - t0} ms`);
  const many: number[] = [];
  for (let i = 0; i < 5000; i++) many.push(0x08); // sha256 × 5000 (message stays 32 bytes)
  const long = concatBytes(OTS_MAGIC, new Uint8Array([0x01, 0x08]), digest, new Uint8Array(many), pending.subarray(OTS_MAGIC.length + 2 + 32));
  check('ots: a receipt longer than 4096 operations is refused', parseOtsReceipt(long) === null);
  check('ots: verifyOtsReceipt reports the refusal as invalid, not confirmed', verifyOtsReceipt(long, digest).receiptValid === false);
}

// ---------------------------------------------------------------------------
console.log('\n— x509.ts: the leaf is the certificate that signed —');
// ---------------------------------------------------------------------------
{
  const caDer = fx('ca.crt.der');
  const leafDer = fx('leaf.crt.der');
  const AT = Date.parse('2026-08-01T12:00:00Z');
  check('chain: leaf-first still verifies', verifyChain([leafDer, caDer], [caDer], AT).linksValid);
  const rev = verifyChain([caDer, leafDer], [caDer], AT);
  check('chain: when chain[0] is not the leaf, the chain fails (x5chain[0] signs)', !rev.linksValid && /not the end of the chain/.test(rev.reason ?? ''), rev.reason ?? '');
  check('chain: an unordered CMS set verifies when the signer is named', verifyChain([caDer, leafDer], [caDer], AT, { leafDer }).linksValid);

  // Duplicate extension: RFC 5280 §4.2 forbids it; a Map would keep the last.
  const k = newKey();
  const dup = makeCert({
    serial: 9, issuer: name('Dup'), subject: name('Dup'), spki: k.spki, signer: k.priv,
    ca: true, extraExt: [seq(oid('551d13'), octet(seq()))],
  });
  let threw = false;
  try { parseCertificate(dup); } catch (e) { threw = /appears twice/.test((e as Error).message); }
  check('cert: a repeated extension (two basicConstraints) is refused', threw);
}

// ---------------------------------------------------------------------------
console.log('\n— rfc3161: a forged token cannot borrow a pinned certificate —');
// ---------------------------------------------------------------------------
// The attack this pins: the token is signed by the attacker's own CA key T.
// The real FreeTSA TSA certificate P is carried below a fake "FreeTSA Root"
// S that holds the REAL root's name and public key, issued by T. Reordered
// by issuer/subject the set is P ← S ← T: P's real signature verifies under
// the real key inside S, T signs S, every link holds, and P (pinned) is in
// the chain. Before the fix the token was valid and anchored to FreeTSA.
const freetsaToken = fx('freetsa-real-token.der');
function embeddedCerts(token: Uint8Array): Uint8Array[] {
  const ci = readTlv(token, 0);
  const sdWrap = readTlv(ci.content, readTlv(ci.content, 0).next);
  const sd = readTlv(sdWrap.content, 0);
  const certsField = tlvChildren(sd.content).find((f) => f.tag === 0xa0)!;
  return tlvChildren(certsField.content).map((c) => c.full);
}
{
  const certs = embeddedCerts(freetsaToken).map((d) => ({ d, c: parseCertificate(d) }));
  const tsaCert = certs.find((x) => !x.c.extensions.has('551d13') || x.c.subjectRaw.length !== x.c.issuerRaw.length || !x.c.subjectRaw.every((b, i) => b === x.c.issuerRaw[i]))!;
  const rootCert = certs.find((x) => x !== tsaCert)!;
  const realRootSpki = (() => {
    // SPKI is the 7th TBS field (after [0] version): copy its bytes.
    const tbs = readTlv(readTlv(rootCert.d, 0).content, 0);
    const f = tlvChildren(tbs.content);
    return f[f[0].tag === 0xa0 ? 6 : 5].full;
  })();
  const T = newKey();
  const tName = name('Attacker Root');
  const tDer = makeCert({ serial: 1, issuer: tName, subject: tName, spki: T.spki, signer: T.priv, ca: true, eku: EKU_TS });
  const sDer = makeCert({ serial: 2, issuer: tName, subject: tsaCert.c.issuerRaw, spki: realRootSpki, signer: T.priv, ca: true });
  const genTime = (() => {
    const mid = new Date((tsaCert.c.notBeforeMs + Math.min(tsaCert.c.notAfterMs, Date.parse('2039-12-31T00:00:00Z'))) / 2);
    return mid.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  })();
  const msg = utf8ToBytes('a forged countersignature');
  const forged = makeToken({ message: msg, signerKey: T.priv, signerCert: tDer, certs: [tsaCert.d, sDer, tDer], genTime });
  const links = verifyChain([tsaCert.d, sDer, tDer], [], Date.parse(genTime.replace(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z')));
  check('attack precondition: P ← S ← T links all verify as a chain led by P', links.linksValid, links.reason ?? '');
  const r = verifyTimestampToken(forged, msg);
  check('attack precondition: the token carries the pinned FreeTSA certificate', pinnedTsaFor(r.tsaFingerprints)?.name?.startsWith('FreeTSA') === true);
  const x5 = verifyChain([tDer, tsaCert.d, sDer], [], null);
  check('x5chain: the same set with the attacker\'s signing cert first (COSE order) does not hold', !x5.linksValid && /not the end of the chain/.test(x5.reason ?? ''), x5.reason ?? '');
  check('rfc3161: a token whose signer is not the chain leaf is NOT valid', r.tokenValid === false && /not the end of the chain/.test(r.reason ?? ''), r.reason ?? '');
}

// ---------------------------------------------------------------------------
console.log('\n— fix 15: RFC 3161 signed attributes —');
// ---------------------------------------------------------------------------
{
  const K = newKey();
  const tName = name('Test TSA (audit)');
  const skid = sha1(K.spki);
  const tsaDer = makeCert({ serial: 0x42, issuer: tName, subject: tName, spki: K.spki, signer: K.priv, eku: EKU_TS, skid });
  const msg = utf8ToBytes('the COSE signature bytes');
  const tok = (attrs?: TokenSpec['attrs'], extra: Partial<TokenSpec> = {}) =>
    verifyTimestampToken(makeToken({ message: msg, signerKey: K.priv, signerCert: tsaDer, certs: [tsaDer], attrs, ...extra }), msg);

  const base = tok();
  check('tsa: the builder\'s conforming token verifies (contentType, messageDigest, ESS v2)', base.tokenValid && base.checked, base.reason ?? '');
  check('tsa: ESS v1 (SHA-1 ESSCertID, as OpenSSL and FreeTSA send) verifies', tok((d) => [d.ct, d.md, d.ess1]).tokenValid);
  check('tsa: ESS v1 and v2 together verify', tok((d) => [d.ct, d.ess1, d.md, d.ess2]).tokenValid);
  check('tsa: ESS v2 without issuerSerial verifies', tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(octet(sha256(tsaDer))))))]).tokenValid);
  check('tsa: ESS v2 with an explicit SHA-512 hash verifies', tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(seq(oid(OID_SHA512)), octet(sha512(tsaDer))))))]).tokenValid);
  check('tsa: SignerInfo identified by subjectKeyIdentifier verifies', tok(undefined, { sidSki: skid }).tokenValid);

  const wrongMd = attr(OID_MD, octet(new Uint8Array(32)));
  const r1 = tok((d) => [d.ct, d.md, wrongMd, d.ess2]);
  check('tsa: two messageDigest attributes (right one first) FAIL', !r1.tokenValid && r1.checked && /more than one message digest/.test(r1.reason ?? ''), r1.reason ?? '');
  const r2 = tok((d) => [d.ct, wrongMd, d.md, d.ess2]);
  check('tsa: two messageDigest attributes (right one last) FAIL', !r2.tokenValid && r2.checked, r2.reason ?? '');
  const r3 = tok((d) => [d.ct, attr(OID_MD, octet(d.tstDigest), octet(new Uint8Array(32))), d.ess2]);
  check('tsa: one messageDigest attribute with two values FAILS', !r3.tokenValid && r3.checked, r3.reason ?? '');
  const r4 = tok((d) => [d.ct, d.ess2]);
  check('tsa: no messageDigest FAILS', !r4.tokenValid && r4.checked, r4.reason ?? '');

  const r5 = tok((d) => [attr(OID_CT, oid(OID_DATA)), d.md, d.ess2]);
  check('tsa: contentType id-data (not TSTInfo) FAILS', !r5.tokenValid && r5.checked && /not a timestamp/.test(r5.reason ?? ''), r5.reason ?? '');
  const r6 = tok((d) => [d.ct, attr(OID_CT, oid(OID_TSTINFO)), d.md, d.ess2]);
  check('tsa: two contentType attributes FAIL', !r6.tokenValid && r6.checked, r6.reason ?? '');
  const r7 = tok((d) => [d.md, d.ess2]);
  check('tsa: no contentType is unchecked (neutral), not valid', !r7.tokenValid && r7.checked === false, r7.reason ?? '');

  const other = makeCert({ serial: 0x43, issuer: tName, subject: name('Some other cert'), spki: K.spki, signer: K.priv });
  const r8 = tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(octet(sha256(other))))))]);
  check('tsa: ESS v2 naming another certificate FAILS', !r8.tokenValid && r8.checked && /certificate hash/.test(r8.reason ?? ''), r8.reason ?? '');
  const r9 = tok((d) => [d.ct, d.md, attr(OID_ESS1, seq(seq(seq(octet(sha1(other))))))]);
  check('tsa: ESS v1 naming another certificate FAILS', !r9.tokenValid && r9.checked, r9.reason ?? '');
  const signer = parseCertificate(tsaDer);
  const badSerial = seq(seq(ctx(4, signer.issuerRaw)), int(0x41));
  const r10 = tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(octet(sha256(tsaDer)), badSerial))))]);
  check('tsa: ESS issuerSerial with the wrong serial FAILS', !r10.tokenValid && r10.checked && /serial/.test(r10.reason ?? ''), r10.reason ?? '');
  const r11 = tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(octet(sha256(tsaDer))))), seq(seq(seq(octet(sha256(tsaDer))))))]);
  check('tsa: a signingCertificate attribute with two values FAILS', !r11.tokenValid && r11.checked, r11.reason ?? '');
  const r12 = tok((d) => [d.ct, d.md, d.ess1, attr(OID_ESS2, seq(seq(seq(octet(sha256(other))))))]);
  check('tsa: a right ESS v1 does not excuse a wrong ESS v2', !r12.tokenValid && r12.checked, r12.reason ?? '');
  const r13 = tok((d) => [d.ct, d.md]);
  check('tsa: ESS absent is unchecked (neutral), never valid and never red', !r13.tokenValid && r13.checked === false && /ESS/.test(r13.reason ?? ''), r13.reason ?? '');
  const r14 = tok((d) => [d.ct, d.md, attr(OID_ESS2, seq(seq(seq(seq(oid('2b0e03021a')), octet(sha1(tsaDer))))))]);
  check('tsa: ESS v2 under an unsupported hash is unchecked, not valid', !r14.tokenValid && r14.checked === false, r14.reason ?? '');

  // Genuine tokens from real TSAs keep verifying.
  const tokenDer = fx('token.der');
  const message = fx('message.bin');
  const g1 = verifyTimestampToken(tokenDer, message);
  check('tsa: the OpenSSL test TSA fixture still verifies', g1.tokenValid, g1.reason ?? '');
  const fMsg = hexToBytes(fs.readFileSync(new URL('../tests/fixtures/freetsa-real-message.hex', import.meta.url), 'utf8').trim());
  const g2 = verifyTimestampToken(freetsaToken, fMsg);
  check('tsa: the real FreeTSA token still verifies and anchors to FreeTSA', g2.tokenValid && pinnedTsaFor(g2.tsaFingerprints) !== null, g2.reason ?? '');
  const g3 = verifyTimestampToken(fx('freetsa-real-resp.der'), fMsg);
  check('tsa: the real FreeTSA response envelope still verifies', g3.tokenValid, g3.reason ?? '');
}

// ---------------------------------------------------------------------------
console.log('\n— fix 16: the IPTC anchor list —');
// ---------------------------------------------------------------------------
{
  const pem = (ders: Uint8Array[]) =>
    ders.map((d) => `-----BEGIN CERTIFICATE-----\n${bytesToBase64(d).replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`).join('');
  const k = newKey();
  const certN = (i: number) => makeCert({ serial: i, issuer: name(`A${i}`), subject: name(`A${i}`), spki: k.spki, signer: k.priv, ca: true });
  const two = parseAnchorList('L', pem([certN(1), certN(2)]));
  check('list: fingerprints and a file SHA-256 are recorded', two.fingerprints.length === 2 && /^[0-9a-f]{64}$/.test(two.listSha256));
  check('list: a duplicated certificate counts once', parseAnchorList('L', pem([certN(1), certN(1)])).fingerprints.length === 1);
  const throws = (f: () => unknown) => { try { f(); return false; } catch { return true; } };
  check('list: no certificates is refused', throws(() => parseAnchorList('L', '<html>maintenance</html>')));
  check('list: a block that is not one DER certificate is refused', throws(() => parseAnchorList('L', pem([certN(1), concatBytes(certN(2), new Uint8Array([0x00]))]))));
  check('list: an absurd count is refused', throws(() => parseAnchorList('L', pem(Array.from({ length: 1001 }, () => certN(3))))));

  const now = Date.parse('2026-12-01T00:00:00Z');
  const cur = { listSha256: 'aa'.repeat(32), fingerprints: ['f1', 'f2', 'f3'] };
  check('list: the first list is adopted', decideAnchorUpdate(null, { listSha256: 'bb'.repeat(32), fingerprints: ['f1'] }, now) === 'adopt');
  check('list: the same file again is same', decideAnchorUpdate(cur, { listSha256: 'aa'.repeat(32), fingerprints: ['f1', 'f2', 'f3'] }, now) === 'same');
  check('list: removals only are adopted at once', decideAnchorUpdate(cur, { listSha256: 'cc'.repeat(32), fingerprints: ['f1', 'f3'] }, now) === 'adopt');
  const add = { listSha256: 'dd'.repeat(32), fingerprints: ['f1', 'f2', 'f3', 'evil'] };
  check('list: an added anchor is held back', decideAnchorUpdate(cur, add, now) === 'hold');
  check('list: …still held when seen again within the day', decideAnchorUpdate({ ...cur, pending: { listSha256: add.listSha256, fingerprints: add.fingerprints, firstSeenAt: new Date(now - ANCHOR_HOLD_MS + 60_000).toISOString() } }, add, now) === 'hold');
  check('list: …adopted when the same file is still served a day later', decideAnchorUpdate({ ...cur, pending: { listSha256: add.listSha256, fingerprints: add.fingerprints, firstSeenAt: new Date(now - ANCHOR_HOLD_MS).toISOString() } }, add, now) === 'adopt');
  check('list: a DIFFERENT pending file does not inherit the hold', decideAnchorUpdate({ ...cur, pending: { listSha256: 'ee'.repeat(32), fingerprints: [], firstSeenAt: '2020-01-01T00:00:00Z' } }, add, now) === 'hold');
  check('list: a hash this release names is adopted at once', decideAnchorUpdate(cur, add, now, [add.listSha256]) === 'adopt');
  check('list: a pre-0.26 cache (no hash) with the same anchors is adopted', decideAnchorUpdate({ fingerprints: ['f1', 'f2'] }, { listSha256: 'ff'.repeat(32), fingerprints: ['f2', 'f1'] }, now) === 'adopt');
  check('refreshDue: never fetched, or a week old', refreshDue({ fetchedAt: null, pendingSince: null }, now) && refreshDue({ fetchedAt: new Date(now - 8 * 86_400_000).toISOString(), pendingSince: null }, now));
  check('refreshDue: fresh and nothing held → no fetch', !refreshDue({ fetchedAt: new Date(now - 3_600_000).toISOString(), pendingSince: null }, now));
  // End to end through refreshIdentityAnchors with an injected fetch.
  let served = pem([certN(1), certN(2)]);
  const listFetch = (async () => ({ ok: true, status: 200, text: async () => served })) as unknown as typeof fetch;
  const fp = (d: Uint8Array) => bytesToHex(sha256(d));
  const s1 = await refreshIdentityAnchors('iptc-publishers', listFetch, now);
  check('refresh: the first list is adopted and its hash exposed', s1.count === 2 && s1.listSha256 === two.listSha256 && s1.pendingSince === null);
  served = pem([certN(1), certN(2), certN(66)]);
  const s2 = await refreshIdentityAnchors('iptc-publishers', listFetch, now + 1000);
  check('refresh: a list adding an anchor is held; the old list stays in use', s2.count === 2 && s2.pendingSince !== null && s2.listSha256 === two.listSha256);
  check('refresh: the held anchor does not recognize anything yet', (await anchorListFor([fp(certN(66))])) === null && (await anchorListFor([fp(certN(1))])) !== null);
  const s3 = await refreshIdentityAnchors('iptc-publishers', listFetch, now + ANCHOR_HOLD_MS + 2000);
  check('refresh: the same list a day later is adopted', s3.count === 3 && s3.pendingSince === null);
  check('refresh: …and now recognizes the added anchor', (await anchorListFor([fp(certN(66))])) !== null);
  served = '<html>captive portal</html>';
  let refused = false;
  try { await refreshIdentityAnchors('iptc-publishers', listFetch, now + 2 * ANCHOR_HOLD_MS); } catch { refused = true; }
  check('refresh: a page that is not a list throws and keeps the list held', refused && (await anchorListFor([fp(certN(66))])) !== null);

  check('refreshDue: a held list a day old → fetch once more', refreshDue({ fetchedAt: new Date(now - 3_600_000).toISOString(), pendingSince: new Date(now - ANCHOR_HOLD_MS).toISOString() }, now));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length > 0) {
  console.log('FAILURES:', failures.join(' | '));
  process.exit(1);
}
console.log('ALL PKI/TIME AUDIT TESTS PASSED');
