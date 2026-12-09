// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Seeded mutation / property fuzzer for the production (hand-rolled) C2PA
 * verifier and the DER parsers under it. Run:
 *   npx tsx scripts/fuzz-verifier.mts [--seconds N] [--seed S] [--coverage]
 *   npx tsx scripts/fuzz-verifier.mts --replay <seed> <iter>
 *
 * Five campaigns, interleaved, all starting from genuinely signed JPEG / PNG /
 * MP4 (monolithic and fragmented) files built the way the capture path
 * builds them, plus the repo's DER fixtures (tests/fixtures):
 *
 *   structural  JUMBF box duplication, reordering, deletion, label swaps,
 *               length edits, leaf byte flips, BMFF root-box edits, APP11
 *               packet edits, PNG chunk edits, truncation, appends, and an
 *               oracle-assisted graft of a self-consistent UNREFERENCED hard
 *               binding over edited media.
 *               Property: INTACT only when every media byte is unchanged
 *               (`allowedDiff` — the manifest container itself and the
 *               spec's /ftyp and fragmented-file /mfra exclusions may move).
 *   binding     The signer is the adversary: the hard-binding assertion is
 *               rewritten with hostile exclusions (overlapping, out of range,
 *               huge, negative, fractional, bigint, duplicate, subset/flags,
 *               mdat/ftyp/uuid xpaths …), its hash is recomputed by an
 *               INDEPENDENT oracle implementation, the claim is re-signed so
 *               every signature and assertion hash holds, and then one media
 *               byte is (usually) flipped.
 *               Property: INTACT only when the oracle says the exclusion set
 *               is well formed AND the flipped byte lies inside an exclusion.
 *               A well-formed, unedited file that does not read INTACT is
 *               reported as FALSE-RED (over-strictness, not a security bug).
 *   record      A signed Source Kit record with every optional block, one to
 *               three values swapped for a value of another type (or
 *               deleted), sometimes re-signed, carried in a re-signed claim.
 *               Property: the report is assembled without a throw.
 *   der         RFC 3161 token and X.509 chain fixtures with byte flips.
 *               Property: a flip inside signed DER (TSTInfo, signedAttrs,
 *               signature, a TBSCertificate) never verifies.
 *   all         No input throws out of a verifier entry point, and none
 *               hangs: a watchdog thread kills the run and prints the
 *               (seed, iteration) of any verification that stalls.
 *
 * Every iteration derives its own PRNG from (seed, iteration), so a finding
 * replays exactly with --replay. Deterministic: fixed keys (RFC 6979
 * signatures), fixed dates. No dependencies beyond what the app ships.
 */

import { deflateSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { Session } from 'node:inspector/promises';
import { sha256 } from '@noble/hashes/sha256';
import { p256 } from '@noble/curves/p256';
import { encode as cborEncode, decode as cborDecode, Encoder, Tag } from 'cbor-x';
import {
  buildC2paSegment, buildC2paStorePng, buildC2paStoreBmff, bmffHashAssertionCbor,
  bmffMandatoryExclusions, hashBmffV2, extractC2paStore, bstr, type C2paManifestParams,
} from '../archive/handrolled-verifier/c2pa';
import { C2PA_UUID_BYTES, buildC2paUuidBox, embedUuidStore, extractC2paStoreBmff, parseRootBoxes } from '../archive/handrolled-verifier/bmff';
import { embedCaBx, extractCaBx, iendOffset, crc32 } from '../archive/handrolled-verifier/png';
import { verifyPhotoBytes, verifyVideoBytes } from '../archive/handrolled-verifier/verifyAsset';
import { embedManifest, VERIFY_JUMD_UUID } from '../archive/handrolled-verifier/jpegApp11';
import { buildSelfSignedCert } from '../src/lib/cert';
import { concatBytes, utf8ToBytes, asciiToBytes, bytesToBase64, bytesToHex } from '../src/lib/bytes';
import { readTlv, verifyChain } from '../src/lib/x509';
import { verifyTimestampToken } from '../src/lib/rfc3161';
import { buildRecord, type AttestationRecord } from '../src/provenance/manifest';
import { signRecord, sha256Hex } from '../src/lib/sign';

// ---------------------------------------------------------------------------
// Fixtures (shared with scripts/test-audit-verifier.mts)
// ---------------------------------------------------------------------------

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
export function bmffBox(type: string, ...content: Uint8Array[]): Uint8Array {
  const body = concatBytes(...content);
  return concatBytes(u32(body.length + 8), utf8ToBytes(type), body);
}
export function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const t = utf8ToBytes(type);
  return concatBytes(u32(data.length), t, data, u32(crc32(concatBytes(t, data))));
}

/** Structurally valid JPEG (SOI, APP0, DQT, SOF0, DHT, SOS, scan, EOI). The verifier never decodes pixels. */
export function syntheticJpeg(): Uint8Array {
  const seg = (marker: number, body: Uint8Array) =>
    concatBytes(new Uint8Array([0xff, marker, ((body.length + 2) >> 8) & 0xff, (body.length + 2) & 0xff]), body);
  const app0 = seg(0xe0, new Uint8Array([0x4a, 0x46, 0x49, 0x46, 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0]));
  const dqt = seg(0xdb, concatBytes(new Uint8Array([0x00]), new Uint8Array(64).fill(1)));
  const sof = seg(0xc0, new Uint8Array([8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
  const dht = seg(0xc4, concatBytes(new Uint8Array([0x00, 0, 1]), new Uint8Array(14), new Uint8Array([0])));
  const sos = seg(0xda, new Uint8Array([1, 1, 0, 0, 0x3f, 0]));
  const scan = new Uint8Array(512);
  for (let i = 0; i < scan.length; i++) scan[i] = (i * 37 + 11) & 0x7f; // 0xff-free entropy stand-in
  return concatBytes(new Uint8Array([0xff, 0xd8]), app0, dqt, sof, dht, sos, scan, new Uint8Array([0xff, 0xd9]));
}

export function syntheticPng(): Uint8Array {
  const w = 8, h = 8;
  const ihdr = concatBytes(u32(w), u32(h), new Uint8Array([8, 2, 0, 0, 0]));
  const raw = new Uint8Array(h * (1 + w * 3));
  for (let i = 0; i < raw.length; i++) raw[i] = i % (1 + w * 3) === 0 ? 0 : (i * 13) & 0xff;
  return concatBytes(
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr), pngChunk('IDAT', new Uint8Array(deflateSync(raw))), pngChunk('IEND', new Uint8Array(0)),
  );
}

/** Monolithic MP4 shape: ftyp, moov (one trak with an stco pointing into mdat), mdat. */
export function syntheticMp4(): Uint8Array {
  const ftyp = bmffBox('ftyp', utf8ToBytes('isom'), u32(0x200), utf8ToBytes('isomiso2mp41'));
  const mdatPayload = new Uint8Array(2048);
  for (let i = 0; i < mdatPayload.length; i++) mdatPayload[i] = (i * 29 + 7) & 0xff;
  const build = (chunkOffset: number) => {
    const stco = bmffBox('stco', u32(0), u32(1), u32(chunkOffset));
    const moov = bmffBox('moov', bmffBox('mvhd', new Uint8Array(100)), bmffBox('trak', bmffBox('mdia', bmffBox('minf', bmffBox('stbl', stco)))));
    return { moov, mdat: bmffBox('mdat', mdatPayload) };
  };
  const probe = build(0);
  const mdatStart = ftyp.length + probe.moov.length;
  const real = build(mdatStart + 8);
  return concatBytes(ftyp, real.moov, real.mdat);
}

export type Kind = 'jpeg' | 'png' | 'mp4';

const FIXED_DATE = new Date('2026-01-01T00:00:00Z');

export interface Signer {
  priv: Uint8Array;
  pub: Uint8Array;
  sign: (d: Uint8Array) => Promise<Uint8Array>;
  cert: Uint8Array;
}

/** Deterministic P-256 signer (RFC 6979) with a self-signed certificate. */
export async function makeSigner(tag: string): Promise<Signer> {
  const priv = sha256(utf8ToBytes('fuzz-verifier key ' + tag));
  const pub = p256.getPublicKey(priv, false);
  const sign = async (d: Uint8Array) => p256.sign(d, priv, { lowS: true }).toDERRawBytes();
  const cert = await buildSelfSignedCert(pub, sign, FIXED_DATE);
  return { priv, pub, sign, cert };
}

/** Manifest params with enough assertion variety for label/box mutations to bite. */
export function params(s: Signer, mime: string, cleanSha: Uint8Array, opts: { tokens?: boolean } = {}): C2paManifestParams {
  return {
    appName: 'ExhibitA/fuzz', mime, title: 'fuzz', instanceId: 'xmp:iid:' + 'ab'.repeat(16),
    telemetry: { note: 'fuzz fixture', n: 1 },
    signDigest: s.sign, certChain: [s.cert], cleanFileSha256: cleanSha,
    // Fake witness tokens: they do not verify (and are reported so), but they
    // make the writer reserve slack and emit the zero pad, which is exactly
    // the unsigned room an attacker gets to play with in a field capture.
    fetchTimestamp: opts.tokens ? async () => [new Uint8Array(600).fill(0x30)] : undefined,
    createdDeclaration: { when: '2026-01-01T00:00:00Z' },
    assetTypes: ['image'],
    trainingMiningDenied: true,
    phashHex: '0123456789abcdef',
    customAssertions: [{ label: 'com.verify.contextTree', data: { root: 'aa'.repeat(32) } }],
  };
}

export async function signedJpeg(s: Signer, opts: { tokens?: boolean } = {}): Promise<Uint8Array> {
  const clean = syntheticJpeg();
  const seg = await buildC2paSegment(params(s, 'image/jpeg', sha256(clean), opts), 2);
  return concatBytes(clean.subarray(0, 2), seg, clean.subarray(2));
}

export async function signedPng(s: Signer, opts: { tokens?: boolean } = {}): Promise<Uint8Array> {
  const clean = syntheticPng();
  const at = iendOffset(clean)!;
  const store = await buildC2paStorePng(params(s, 'image/png', sha256(clean), opts), at);
  return embedCaBx(clean, store);
}

/** Mirrors the BMFF hash fixpoint in src/provenance/attest.ts. */
export async function signedMp4(s: Signer, opts: { tokens?: boolean } = {}): Promise<Uint8Array> {
  const clean = syntheticMp4();
  const exclusions = bmffMandatoryExclusions(C2PA_UUID_BYTES);
  const p = { ...params(s, 'video/mp4', sha256(clean), opts), assetTypes: ['video'] };
  let fixed: number | null = null;
  let hash: Uint8Array = new Uint8Array(32);
  for (let round = 0; round < 12; round++) {
    const store = await buildC2paStoreBmff(p, bmffHashAssertionCbor(hash, exclusions), fixed);
    const embedded = embedUuidStore(clean, store);
    const actual = hashBmffV2(embedded, exclusions);
    if (fixed !== null && store.length === fixed && actual.every((v, i) => v === hash[i])) return embedded;
    hash = actual;
    fixed = store.length;
  }
  throw new Error('fixture: BMFF embed did not converge');
}

/**
 * Fragmented MP4 shape: ftyp, moov (with mvex), moof, mdat, mfra. The capture
 * path never writes one (embedUuidStore refuses fragmentation), but foreign
 * files are fragmented and the /mfra exclusion only means something here.
 */
export function syntheticFragmentedMp4(): Uint8Array {
  const ftyp = bmffBox('ftyp', utf8ToBytes('iso6'), u32(0), utf8ToBytes('iso6mp41'));
  const moov = bmffBox('moov', bmffBox('mvhd', new Uint8Array(100)), bmffBox('trak', bmffBox('tkhd', new Uint8Array(84))),
    bmffBox('mvex', bmffBox('trex', new Uint8Array(24))));
  const moof = bmffBox('moof', bmffBox('mfhd', u32(0), u32(1)), bmffBox('traf', bmffBox('tfhd', u32(0x020000), u32(1)), bmffBox('trun', u32(0), u32(1), new Uint8Array(4))));
  const payload = new Uint8Array(1024);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 41 + 3) & 0xff;
  const mdat = bmffBox('mdat', payload);
  const mfra = bmffBox('mfra', bmffBox('tfra', u32(0x01000000), u32(1), u32(0), u32(1), new Uint8Array(19)), bmffBox('mfro', u32(0), u32(0)));
  // mfro carries the mfra size; patch it now that the size is known.
  const out = concatBytes(ftyp, moov, moof, mdat, mfra);
  const n = mfra.length;
  out.set(u32(n), out.length - 4);
  return out;
}

/** Signs a fragmented MP4. No chunk-offset repair: fragments address data relative to moof. */
export async function signedFragmentedMp4(s: Signer): Promise<Uint8Array> {
  const clean = syntheticFragmentedMp4();
  const ftypEnd = rd32(clean, 0);
  const exclusions = bmffMandatoryExclusions(C2PA_UUID_BYTES);
  const p = { ...params(s, 'video/mp4', sha256(clean)), assetTypes: ['video'] };
  let fixed: number | null = null;
  let hash: Uint8Array = new Uint8Array(32);
  for (let round = 0; round < 12; round++) {
    const store = await buildC2paStoreBmff(p, bmffHashAssertionCbor(hash, exclusions), fixed);
    const embedded = concatBytes(clean.subarray(0, ftypEnd), buildC2paUuidBox(store), clean.subarray(ftypEnd));
    const actual = hashBmffV2(embedded, exclusions);
    if (fixed !== null && store.length === fixed && actual.every((v, i) => v === hash[i])) return embedded;
    hash = actual;
    fixed = store.length;
  }
  throw new Error('fixture: fragmented BMFF embed did not converge');
}

// ---------------------------------------------------------------------------
// JUMBF tree + container re-wrapping (what an attacker editing a store does)
// ---------------------------------------------------------------------------

/** A parsed box: superboxes ('jumb') keep children (jumd first); leaves keep their content. */
export interface JNode { type: string; content: Uint8Array; children: JNode[] | null }

const rd32 = (b: Uint8Array, o: number) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

/** Parses a box sequence. Superboxes recurse; anything malformed becomes one opaque leaf. */
export function parseBoxes(b: Uint8Array, depth = 0): JNode[] {
  const out: JNode[] = [];
  let o = 0;
  while (o + 8 <= b.length) {
    const len = rd32(b, o);
    const type = String.fromCharCode(b[o + 4], b[o + 5], b[o + 6], b[o + 7]);
    if (len < 8 || o + len > b.length) { out.push({ type: '????', content: b.slice(o), children: null }); return out; }
    const content = b.slice(o + 8, o + len);
    out.push({ type, content, children: type === 'jumb' && depth < 12 ? parseBoxes(content, depth + 1) : null });
    o += len;
  }
  if (o < b.length) out.push({ type: '????', content: b.slice(o), children: null });
  return out;
}

export function serializeBoxes(nodes: JNode[]): Uint8Array {
  return concatBytes(...nodes.map((n) => {
    if (n.type === '????') return n.content;
    const body = n.children ? serializeBoxes(n.children) : n.content;
    return concatBytes(u32(body.length + 8), utf8ToBytes(n.type), body);
  }));
}

/** The jumd label of a superbox, or null. */
export function labelOf(n: JNode): string | null {
  const d = n.children?.[0];
  if (!d || d.type !== 'jumd' || d.content.length < 17) return null;
  let q = 17;
  while (q < d.content.length && d.content[q] !== 0) q++;
  return Buffer.from(d.content.subarray(17, q)).toString('latin1');
}

export function setLabel(n: JNode, label: string): void {
  const d = n.children?.[0];
  if (!d || d.type !== 'jumd') return;
  d.content = concatBytes(d.content.subarray(0, 17), utf8ToBytes(label), new Uint8Array([0]));
}

/** Depth-first list of every superbox with its path. */
export function superboxes(nodes: JNode[], path: string[] = []): { node: JNode; path: string[] }[] {
  const out: { node: JNode; path: string[] }[] = [];
  for (const n of nodes) {
    if (!n.children) continue;
    const p = [...path, labelOf(n) ?? '?'];
    out.push({ node: n, path: p });
    out.push(...superboxes(n.children, p));
  }
  return out;
}

/** Finds a superbox by its label path (e.g. ['c2pa', '*', 'c2pa.assertions']; '*' matches any label). */
export function findPath(nodes: JNode[], path: string[]): JNode | null {
  return superboxes(nodes).find((s) => s.path.length === path.length && s.path.every((l, i) => path[i] === '*' || path[i] === l))?.node ?? null;
}

/** ISO 19566-5 APP11 packet chain for a store, max-size packets, given En. */
export function app11Chain(store: Uint8Array, en = 0x0211): Uint8Array {
  const chunkMax = 65533 - 8;
  const out: Uint8Array[] = [];
  for (let z = 1, off = 0; ; z++) {
    const chunk = store.subarray(off, Math.min(off + chunkMax, store.length));
    off += chunk.length;
    const payload = concatBytes(new Uint8Array([0x4a, 0x50, (en >> 8) & 0xff, en & 0xff]), u32(z), chunk);
    const L = payload.length + 2;
    out.push(concatBytes(new Uint8Array([0xff, 0xeb, (L >> 8) & 0xff, L & 0xff]), payload));
    if (off >= store.length) break;
  }
  return concatBytes(...out);
}

/** The store inside a signed file, and a function that puts a replacement store back in the same place. */
export function openContainer(kind: Kind, file: Uint8Array): { store: Uint8Array; rewrap: (store: Uint8Array, extra?: Uint8Array) => Uint8Array } | null {
  if (kind === 'jpeg') {
    const s = extractC2paStore(file);
    if (!s) return null;
    return {
      store: s.payload,
      rewrap: (st, extra = new Uint8Array(0)) =>
        concatBytes(file.subarray(0, s.segmentStart), app11Chain(st), extra, file.subarray(s.segmentStart + s.segmentLength)),
    };
  }
  if (kind === 'png') {
    const c = extractCaBx(file);
    if (!c) return null;
    return {
      store: c.store,
      rewrap: (st, extra = new Uint8Array(0)) =>
        concatBytes(file.subarray(0, c.chunkStart), pngChunk('caBX', st), extra, file.subarray(c.chunkStart + c.chunkLength)),
    };
  }
  let b: ReturnType<typeof extractC2paStoreBmff>;
  try { b = extractC2paStoreBmff(file); } catch { return null; }
  if (!b) return null;
  return {
    store: b.payload,
    rewrap: (st, extra = new Uint8Array(0)) =>
      concatBytes(file.subarray(0, b!.boxStart), buildC2paUuidBox(st), extra, file.subarray(b!.boxStart + b!.boxSize)),
  };
}

// ---------------------------------------------------------------------------
// The oracle: which byte differences the spec lets through without re-signing
// ---------------------------------------------------------------------------

/**
 * The span of a legacy (pre-C2PA) Source Kit APP11 group: every APP11 "JP"
 * segment sharing the En of a Z=1 packet that opens with the verify JUMD
 * uuid, when those segments are one contiguous run. The legacy verifier
 * strips that group before hashing, so bytes inside it are not media.
 */
function legacySpan(b: Uint8Array): { start: number; end: number } | null {
  if (b[0] !== 0xff || b[1] !== 0xd8) return null;
  const segs: { start: number; end: number; en: number | null; first: boolean }[] = [];
  let o = 2;
  while (o + 4 <= b.length && b[o] === 0xff) {
    const marker = b[o + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const len = (b[o + 2] << 8) | b[o + 3];
    if (len < 2 || o + 2 + len > b.length) return null;
    const p = b.subarray(o + 4, o + 2 + len);
    const jp = marker === 0xeb && p.length >= 8 && p[0] === 0x4a && p[1] === 0x50;
    const z = jp ? rd32(p, 4) : 0;
    const first = jp && z === 1 && p.length >= 40 && VERIFY_JUMD_UUID.every((v, i) => p[24 + i] === v);
    segs.push({ start: o, end: o + 2 + len, en: jp ? (p[2] << 8) | p[3] : null, first });
    o += 2 + len;
  }
  const head = segs.find((x) => x.first);
  if (!head) return null;
  const group = segs.filter((x) => x.en === head.en);
  for (let i = 1; i < group.length; i++) if (group[i].start !== group[i - 1].end) return null;
  return { start: group[0].start, end: group[group.length - 1].end };
}

/** The manifest container's span in `bytes` (APP11 chain / caBX chunk / C2PA uuid box). */
function manifestSpan(kind: Kind, bytes: Uint8Array): { start: number; end: number } | null {
  try {
    if (kind === 'jpeg') {
      const s = extractC2paStore(bytes);
      return s ? { start: s.segmentStart, end: s.segmentStart + s.segmentLength } : legacySpan(bytes);
    }
    if (kind === 'png') {
      const c = extractCaBx(bytes);
      return c ? { start: c.chunkStart, end: c.chunkStart + c.chunkLength } : null;
    }
    const b = extractC2paStoreBmff(bytes);
    return b ? { start: b.boxStart, end: b.boxStart + b.boxSize } : null;
  } catch {
    return null;
  }
}

/**
 * True when `mutant` equals `orig` once each file's manifest container is
 * cut out — every MEDIA byte unchanged, only credentials moved. For BMFF the
 * spec's mandatory /ftyp exclusion lets ftyp CONTENT change at the same size
 * (spec-level, disclosed in the audit report rather than flagged here).
 */
export function allowedDiff(kind: Kind, orig: Uint8Array, mutant: Uint8Array): boolean {
  const so = manifestSpan(kind, orig);
  const sm = manifestSpan(kind, mutant);
  if (!so || !sm) return false;
  const cut = (b: Uint8Array, s: { start: number; end: number }) => concatBytes(b.subarray(0, s.start), b.subarray(s.end));
  let a = cut(orig, so);
  let m = cut(mutant, sm);
  if (kind === 'mp4') {
    try {
      // A fragmented file's single trailing mfra is spec-exempt (and last,
      // so its size moves no other box's offset).
      const trailingMfra = (b: Uint8Array): number => {
        const boxes = parseRootBoxes(b);
        const last = boxes[boxes.length - 1];
        const ok = boxes.some((x) => x.type === 'moof') && boxes.filter((x) => x.type === 'mfra').length === 1 && last?.type === 'mfra';
        return ok ? last.start : b.length;
      };
      a = a.subarray(0, trailingMfra(a));
      m = m.subarray(0, trailingMfra(m));
    } catch { /* strict compare below */ }
    if (a.length === m.length) {
      try {
        const fa = parseRootBoxes(a)[0];
        const fm = parseRootBoxes(m)[0];
        if (fa?.type === 'ftyp' && fm?.type === 'ftyp' && fa.size === fm.size) {
          a = a.subarray(fa.size);
          m = m.subarray(fm.size);
        }
      } catch { /* strict compare below */ }
    }
  }
  return a.length === m.length && a.every((v, i) => v === m[i]);
}

// ---------------------------------------------------------------------------
// PRNG + mutation operators
// ---------------------------------------------------------------------------

/** mulberry32 — tiny, seedable, good enough for mutation choice. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = <T,>(arr: T[], r: () => number): T => arr[Math.floor(r() * arr.length)];

const KNOWN_LABELS = [
  'c2pa', 'c2pa.claim', 'c2pa.claim.v2', 'c2pa.signature', 'c2pa.assertions', 'c2pa.hash.data',
  'c2pa.hash.bmff.v2', 'c2pa.hash.bmff.v3', 'com.verify.telemetry', 'com.verify.app-attest',
  'c2pa.actions.v2', 'c2pa.soft-binding', 'com.verify.contextTree', 'c2pa.hash.data__1', '',
];

/** Store-level (JUMBF tree) mutations. Returns null when the op had nothing to act on. */
type StoreOp = (tree: JNode[], r: () => number) => string | null;
const STORE_OPS: StoreOp[] = [
  (t, r) => { // duplicate a child box in place
    const sb = superboxes(t).filter((s) => s.node.children!.length > 1); if (!sb.length) return null;
    const s = pick(sb, r); const kids = s.node.children!; const i = 1 + Math.floor(r() * (kids.length - 1));
    kids.splice(r() < 0.5 ? i : i + 1, 0, structuredClone(kids[i]));
    return `dup ${s.path.join('/')}[${i}]`;
  },
  (t, r) => { // delete a child box
    const sb = superboxes(t).filter((s) => s.node.children!.length > 1); if (!sb.length) return null;
    const s = pick(sb, r); const kids = s.node.children!; const i = 1 + Math.floor(r() * (kids.length - 1));
    kids.splice(i, 1);
    return `del ${s.path.join('/')}[${i}]`;
  },
  (t, r) => { // swap two children
    const sb = superboxes(t).filter((s) => s.node.children!.length > 2); if (!sb.length) return null;
    const s = pick(sb, r); const kids = s.node.children!;
    const i = 1 + Math.floor(r() * (kids.length - 1)); const j = 1 + Math.floor(r() * (kids.length - 1));
    [kids[i], kids[j]] = [kids[j], kids[i]];
    return `swap ${s.path.join('/')}[${i},${j}]`;
  },
  (t, r) => { // relabel a superbox
    const sb = superboxes(t); if (!sb.length) return null;
    const s = pick(sb, r); const l = pick(KNOWN_LABELS, r); setLabel(s.node, l);
    return `relabel ${s.path.join('/')}→${l}`;
  },
  (t, r) => { // move a box into a different superbox (nesting confusion)
    const sb = superboxes(t); if (sb.length < 2) return null;
    const from = pick(sb.filter((s) => s.node.children!.length > 1), r); if (!from) return null;
    const to = pick(sb, r);
    const kids = from.node.children!; const i = 1 + Math.floor(r() * (kids.length - 1));
    const [moved] = kids.splice(i, 1);
    if (to.node === moved) { kids.splice(i, 0, moved); return null; }
    to.node.children!.push(moved);
    return `move ${from.path.join('/')}[${i}]→${to.path.join('/')}`;
  },
  (t, r) => { // flip a byte inside a leaf (CBOR/JSON/COSE content)
    const leaves: JNode[] = [];
    const walk = (ns: JNode[]) => { for (const n of ns) { if (n.children) walk(n.children); else if (n.content.length) leaves.push(n); } };
    walk(t); if (!leaves.length) return null;
    const leaf = pick(leaves, r); const c = new Uint8Array(leaf.content);
    c[Math.floor(r() * c.length)] ^= 1 << Math.floor(r() * 8); leaf.content = c;
    return `leaf-flip ${leaf.type}`;
  },
  (t, r) => { // truncate or extend a leaf (shifts everything after it)
    const leaves: JNode[] = [];
    const walk = (ns: JNode[]) => { for (const n of ns) { if (n.children) walk(n.children); else leaves.push(n); } };
    walk(t); if (!leaves.length) return null;
    const leaf = pick(leaves, r);
    leaf.content = r() < 0.5 ? leaf.content.slice(0, Math.floor(r() * leaf.content.length)) : concatBytes(leaf.content, new Uint8Array(1 + Math.floor(r() * 16)));
    return `leaf-resize ${leaf.type}`;
  },
  (t, r) => { // shrink the manifest label (frees unsigned room in the container)
    const m = t[0]?.children?.find((c, i) => i > 0 && c.children); if (!m) return null;
    setLabel(m, r() < 0.5 ? '' : 'x');
    return 'shrink-manifest-label';
  },
];

/** File-level mutations. */
type FileOp = (kind: Kind, b: Uint8Array, r: () => number) => { out: Uint8Array; name: string };
const FILE_OPS: FileOp[] = [
  (_k, b, r) => { const o = new Uint8Array(b); const n = 1 + Math.floor(r() * 4); for (let i = 0; i < n; i++) o[Math.floor(r() * o.length)] ^= 1 << Math.floor(r() * 8); return { out: o, name: 'bitflip' }; },
  (_k, b, r) => ({ out: b.subarray(0, Math.floor(r() * b.length)), name: 'truncate' }),
  (_k, b, r) => ({ out: concatBytes(b, pick([new Uint8Array([0]), new Uint8Array(8), bmffBox('free', new Uint8Array(4)), bmffBox('mfra', new Uint8Array(8)), bmffBox('ftyp', utf8ToBytes('evil'), new Uint8Array(8)), bmffBox('uuid', C2PA_UUID_BYTES, new Uint8Array(4), utf8ToBytes('manifest'), new Uint8Array(9))], r)), name: 'append' }),
  (kind, b, r) => { // media edit just past the container (the classic tamper)
    const span = manifestSpan(kind, b);
    const o = new Uint8Array(b);
    const from = span ? span.end : 0;
    if (from >= o.length) return { out: o, name: 'media-noop' };
    o[from + Math.floor(r() * (o.length - from))] ^= 0x55;
    return { out: o, name: 'media-edit' };
  },
  (kind, b, r) => { // edit inside the container's own framing (APP11 Z/En, uuid purpose/merkle, caBX CRC)
    const span = manifestSpan(kind, b); if (!span) return { out: b, name: 'frame-noop' };
    const o = new Uint8Array(b);
    const off = kind === 'jpeg' ? pick([5, 6, 7, 11], r) : kind === 'png' ? pick([0, 3, (span.end - span.start) - 1], r) : pick([3, 25, 30, 37, 44], r);
    if (span.start + off < o.length) o[span.start + off] ^= pick([1, 0x80], r);
    return { out: o, name: `frame-edit@${off}` };
  },
  (kind, b, r) => { // insert a foreign segment/chunk/box right after the container
    const span = manifestSpan(kind, b); if (!span) return { out: b, name: 'insert-noop' };
    const blob = kind === 'jpeg'
      ? new Uint8Array([0xff, 0xfe, 0x00, 0x06, 0x41, 0x42, 0x43, 0x44])
      : kind === 'png' ? pngChunk('tEXt', utf8ToBytes('Comment\0evil')) : bmffBox('free', new Uint8Array(4));
    void r;
    return { out: concatBytes(b.subarray(0, span.end), blob, b.subarray(span.end)), name: 'insert-after-container' };
  },
];

/**
 * Oracle-assisted "smart" attacks — what an adversary reading the source would
 * try, which random mutation is unlikely to stumble on: edit the media, then
 * graft a self-consistent UNREFERENCED hard binding computed over the edited
 * file under each binding label, keeping the container size fixed.
 */
export function graftBinding(kind: Kind, file: Uint8Array, label: string, editMedia: boolean): Uint8Array | null {
  const c = openContainer(kind, file); if (!c) return null;
  const span = manifestSpan(kind, file)!;
  let media = new Uint8Array(file);
  if (editMedia) media[media.length - 3] ^= 0x5a; // an mdat / scan / IDAT-trailer byte
  const tree = parseBoxes(c.store);
  const assertions = findPath(tree, ['c2pa', '*', 'c2pa.assertions']);
  if (!assertions) return null;
  const build = (hash: Uint8Array, exclusionLen: number): Uint8Array => {
    const body = kind === 'mp4'
      ? bmffHashAssertionCbor(hash, bmffMandatoryExclusions(C2PA_UUID_BYTES))
      : cborEncode({ exclusions: [{ start: span.start, length: exclusionLen }], alg: 'sha256', hash, name: 'jumbf manifest', pad: new Uint8Array(10) });
    const jumd = concatBytes(utf8ToBytes('cbor'), new Uint8Array([0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71]), new Uint8Array([0x03]), utf8ToBytes(label), new Uint8Array([0]));
    const node: JNode = { type: 'jumb', content: new Uint8Array(0), children: [{ type: 'jumd', content: jumd, children: null }, { type: 'cbor', content: body, children: null }] };
    const t2 = parseBoxes(c.store);
    findPath(t2, ['c2pa', '*', 'c2pa.assertions'])!.children!.push(node);
    return serializeBoxes(t2);
  };
  // Size is independent of the hash VALUE, so two passes converge.
  const reopen = (m: Uint8Array) => openContainer(kind, m)!;
  const mediaC = reopen(media);
  let store = build(new Uint8Array(32), 0);
  let out = mediaC.rewrap(store);
  const newSpan = manifestSpan(kind, out); if (!newSpan) return null;
  const len = newSpan.end - newSpan.start;
  store = build(new Uint8Array(32), len);
  out = mediaC.rewrap(store);
  const hash = kind === 'mp4'
    ? hashBmffV2(out, bmffMandatoryExclusions(C2PA_UUID_BYTES))
    : sha256(concatBytes(out.subarray(0, span.start), out.subarray(span.start + len)));
  return mediaC.rewrap(build(hash, len));
}

export interface Mutant { out: Uint8Array; names: string[] }

export function mutate(kind: Kind, seedBytes: Uint8Array, r: () => number): Mutant {
  let cur = seedBytes;
  const names: string[] = [];
  const steps = 1 + Math.floor(r() * 3);
  for (let s = 0; s < steps; s++) {
    const roll = r();
    if (roll < 0.5) {
      const c = openContainer(kind, cur);
      if (!c) { const f = pick(FILE_OPS, r)(kind, cur, r); cur = f.out; names.push(f.name); continue; }
      const tree = parseBoxes(c.store);
      const name = pick(STORE_OPS, r)(tree, r);
      if (!name) continue;
      cur = c.rewrap(serializeBoxes(tree));
      names.push(name);
    } else if (roll < 0.9) {
      const f = pick(FILE_OPS, r)(kind, cur, r); cur = f.out; names.push(f.name);
    } else {
      const label = pick(['c2pa.hash.data', 'c2pa.hash.bmff.v2', 'c2pa.hash.bmff.v3'], r);
      const g = graftBinding(kind, cur, label, r() < 0.8);
      if (g) { cur = g; names.push(`graft-binding:${label}`); }
    }
  }
  return { out: cur, names };
}

// ---------------------------------------------------------------------------
// Binding campaign: the signer is the adversary
// ---------------------------------------------------------------------------

const cbor = new Encoder({ tagUint8Array: false, useRecords: false } as ConstructorParameters<typeof Encoder>[0]);
const cenc = (v: unknown): Uint8Array => new Uint8Array(cbor.encode(v));

/**
 * Replaces the content of assertion `label` in the ACTIVE manifest, updates
 * the claim's reference hash for it and re-signs the claim with `signer`, so
 * the signature and every assertion hash hold. What a signer (or anyone who
 * holds a key the file is then attributed to) can write. Returns null when
 * the store does not have that shape.
 */
export function resignStore(store: Uint8Array, signer: Signer, label: string, body: Uint8Array): Uint8Array | null {
  const tree = parseBoxes(store);
  const manifests = superboxes(tree).filter((x) => x.path.length === 2);
  const m = manifests[manifests.length - 1]?.node;
  if (!m) return null;
  const child = (l: string) => m.children!.find((c) => c.children && labelOf(c) === l) ?? null;
  const assertions = child('c2pa.assertions');
  const claimNode = child('c2pa.claim') ?? child('c2pa.claim.v2');
  const sigNode = child('c2pa.signature');
  const target = assertions?.children?.find((c) => c.children && labelOf(c) === label);
  if (!assertions || !claimNode || !sigNode || !target || target.children!.length < 2) return null;
  target.children![1] = { type: target.children![1].type, content: body, children: null };
  const assertionHash = sha256(serializeBoxes([target]).subarray(8));

  const claim = cborDecode(claimNode.children![1].content) as Record<string, unknown>;
  for (const key of ['assertions', 'created_assertions', 'gathered_assertions']) {
    const refs = claim[key];
    if (!Array.isArray(refs)) continue;
    for (const r of refs as { url?: string; hash?: Uint8Array }[]) {
      if (typeof r?.url === 'string' && r.url.endsWith('/' + label)) r.hash = assertionHash;
    }
  }
  const claimBytes = cenc(claim);
  claimNode.children![1] = { type: 'cbor', content: claimBytes, children: null };

  const coseRaw = cborDecode(sigNode.children![1].content) as Tag | unknown[];
  const arr = (coseRaw instanceof Tag ? coseRaw.value : coseRaw) as unknown[];
  const protectedBytes = arr[0] as Uint8Array;
  const sigStructure = concatBytes(new Uint8Array([0x84, 0x6a]), asciiToBytes('Signature1'), bstr(protectedBytes), new Uint8Array([0x40]), bstr(claimBytes));
  arr[3] = p256.sign(sha256(sigStructure), signer.priv, { lowS: true }).toCompactRawBytes();
  sigNode.children![1] = { type: 'cbor', content: cenc(coseRaw instanceof Tag ? new Tag(arr, coseRaw.tag) : arr), children: null };
  return serializeBoxes(tree);
}

/** Hostile-but-encodable exclusion values (CBOR ints, floats, bigints, strings, null). */
function hostileNumber(r: () => number, near: number): unknown {
  return pick<unknown>([
    near, near + 1, near - 1, 0, -1, -near, near / 2 + 0.5, Number.NaN, Number.POSITIVE_INFINITY,
    2 ** 32, 2 ** 53 + 2, BigInt(Math.max(0, near)), String(near), null, undefined, 1e300,
  ], r);
}

interface HashDataRange { start: unknown; length: unknown; [k: string]: unknown }

/** Exclusion lists for c2pa.hash.data, from exactly right to hostile. */
function hashDataExclusions(r: () => number, span: { start: number; length: number }, fileLen: number): HashDataRange[] {
  const exact = (): HashDataRange => ({ start: span.start, length: span.length });
  const randRange = (): HashDataRange => {
    const a = Math.floor(r() * fileLen);
    return { start: a, length: 1 + Math.floor(r() * Math.max(1, Math.min(64, fileLen - a))) };
  };
  switch (Math.floor(r() * 14)) {
    case 0: return [exact()];
    case 1: return [exact(), randRange()];
    case 2: return [randRange(), exact(), randRange()];
    case 3: return [{ start: span.start - 1 - Math.floor(r() * 8), length: span.length + 2 + Math.floor(r() * 16) }];
    case 4: return [{ start: span.start, length: span.length - 1 }];
    case 5: return [exact(), exact()];
    case 6: return [exact(), { start: Math.floor(r() * fileLen), length: 0 }, { start: -5, length: -3 }];
    case 7: return [{ start: hostileNumber(r, span.start), length: hostileNumber(r, span.length) }];
    case 8: return [exact(), { start: hostileNumber(r, span.start + span.length), length: hostileNumber(r, 4) }];
    case 9: return [];
    case 10: return [exact(), { start: 0, length: span.start }, { start: span.start + span.length, length: fileLen - span.start - span.length }];
    case 11: return [{ ...exact(), extra: 'x' }, { start: fileLen - 1, length: 1 }];
    case 12: return [exact(), { start: span.start + span.length, length: 1 }];
    default: return [exact(), { start: Math.floor(r() * span.start), length: 2 ** 31 }];
  }
}

/**
 * The oracle's own reading of a c2pa.hash.data exclusion list: which bytes
 * are excluded, or null when the list is not one a well-formed binding may
 * carry. Written independently of sha256ExcludingRanges. Entries whose
 * length is not positive exclude nothing and are ignored.
 */
export function oracleHashDataMask(ex: unknown, fileLen: number, span: { start: number; length: number } | null): Uint8Array | null {
  if (!Array.isArray(ex) || ex.length === 0) return null;
  const mask = new Uint8Array(fileLen);
  let exactSpan = false;
  let excluded = 0;
  for (const e of ex) {
    if (!e || typeof e !== 'object') return null;
    const { start, length } = e as { start: unknown; length: unknown };
    if (typeof start !== 'number' || typeof length !== 'number') return null;
    // A length that is not a finite number is malformed; a zero or negative
    // one excludes nothing and is ignored (whatever its start says).
    if (!Number.isFinite(length)) return null;
    if (length <= 0) continue;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(length) || start < 0 || start + length > fileLen) return null;
    for (let i = start; i < start + length; i++) {
      if (mask[i]) return null; // overlap
      mask[i] = 1;
    }
    excluded += length;
    if (span && start === span.start && length === span.length) exactSpan = true;
  }
  if (span && !exactSpan) return null;
  if (excluded >= fileLen) return null;
  return mask;
}

function sha256Masked(bytes: Uint8Array, mask: Uint8Array): Uint8Array {
  const h = sha256.create();
  let runStart = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const keep = i < bytes.length && !mask[i];
    if (keep && runStart < 0) runStart = i;
    if (!keep && runStart >= 0) { h.update(bytes.subarray(runStart, i)); runStart = -1; }
  }
  return h.digest();
}

/** Independent root-box walker (32-bit, largesize and to-EOF sizes). Null on malformed. */
function oracleRootBoxes(b: Uint8Array): { type: string; start: number; size: number }[] | null {
  const out: { type: string; start: number; size: number }[] = [];
  let o = 0;
  while (o < b.length) {
    if (o + 8 > b.length) return null;
    let size = rd32(b, o);
    const type = String.fromCharCode(b[o + 4], b[o + 5], b[o + 6], b[o + 7]);
    let hdr = 8;
    if (size === 1) { if (o + 16 > b.length) return null; size = rd32(b, o + 8) * 2 ** 32 + rd32(b, o + 12); hdr = 16; }
    else if (size === 0) size = b.length - o;
    if (size < hdr || o + size > b.length) return null;
    out.push({ type, start: o, size });
    o += size;
  }
  return out;
}

interface BmffEx { xpath?: unknown; length?: unknown; data?: unknown; subset?: unknown; version?: unknown; flags?: unknown }

/** Oracle: does exclusion list `ex` (already shape-checked) exempt this root box? */
function oracleBoxExcluded(b: Uint8Array, box: { type: string; start: number; size: number }, ex: BmffEx[]): boolean {
  return ex.some((e) => {
    if (e.xpath !== '/' + box.type) return false;
    if (e.length != null && e.length !== box.size) return false;
    for (const d of (e.data as { offset: number; value: Uint8Array }[] | null | undefined) ?? []) {
      if (box.start + d.offset + d.value.length > box.start + box.size) return false;
      for (let i = 0; i < d.value.length; i++) if (b[box.start + d.offset + i] !== d.value[i]) return false;
    }
    return true;
  });
}

/** Shape check for a hash.bmff exclusion list (the parts a verifier must honor or refuse). */
function oracleBmffShapeOk(ex: unknown): ex is BmffEx[] {
  if (!Array.isArray(ex) || ex.length === 0) return false;
  return ex.every((e) => {
    if (!e || typeof e !== 'object') return false;
    const x = e as BmffEx;
    if (typeof x.xpath !== 'string') return false;
    if (x.subset != null || x.version != null || x.flags != null) return false;
    if (x.length != null && !(typeof x.length === 'number' && Number.isSafeInteger(x.length) && x.length >= 0)) return false;
    if (x.data != null) {
      if (!Array.isArray(x.data)) return false;
      if (!x.data.every((d) => d && typeof d === 'object' && Number.isSafeInteger((d as { offset: unknown }).offset) &&
        (d as { offset: number }).offset >= 0 && (d as { value: unknown }).value instanceof Uint8Array)) return false;
    }
    return true;
  });
}

function oracleHashBmff(b: Uint8Array, boxes: { type: string; start: number; size: number }[], ex: BmffEx[]): Uint8Array {
  const h = sha256.create();
  for (const box of boxes) {
    if (oracleBoxExcluded(b, box, ex)) continue;
    const off = new Uint8Array(8);
    off.set(u32(Math.floor(box.start / 2 ** 32)), 0);
    off.set(u32(box.start % 2 ** 32), 4);
    h.update(off);
    h.update(b.subarray(box.start, box.start + box.size));
  }
  return h.digest();
}

function bmffExclusions(r: () => number, boxes: { type: string; start: number; size: number }[]): BmffEx[] {
  const mand = (): BmffEx[] => [
    { xpath: '/uuid', data: [{ offset: 8, value: C2PA_UUID_BYTES }] }, { xpath: '/ftyp' }, { xpath: '/mfra' },
  ];
  const someBox = pick(boxes, r);
  switch (Math.floor(r() * 16)) {
    case 0: return mand();
    case 1: return [...mand(), { xpath: '/moov' }];
    case 2: return [...mand(), { xpath: '/mdat' }];
    case 3: return [{ xpath: '/uuid' }, { xpath: '/ftyp' }];
    case 4: return [{ xpath: '/uuid', length: boxes.find((b) => b.type === 'uuid')?.size ?? 0, data: [{ offset: 8, value: C2PA_UUID_BYTES }] }, { xpath: '/ftyp', length: hostileNumber(r, boxes[0].size) }];
    case 5: return [{ xpath: '/uuid', data: [{ offset: hostileNumber(r, 8), value: C2PA_UUID_BYTES }] }, { xpath: '/ftyp' }];
    case 6: return [...mand(), { xpath: '/moov/trak' }, { xpath: '/' + someBox.type + '[1]' }];
    case 7: return [{ ...mand()[0], subset: [{ offset: 0, length: 16 }] }, { xpath: '/ftyp' }];
    case 8: return [{ ...mand()[0], version: 1, flags: new Uint8Array(3) }, { xpath: '/ftyp' }];
    case 9: return [{ xpath: '/uuid', data: [{ offset: 8, value: C2PA_UUID_BYTES }], length: null, subset: null, version: null, flags: null }, { xpath: '/ftyp', data: null }, { xpath: '/mfra', length: null }];
    case 10: return [{ xpath: '/ftyp' }, { xpath: '/mfra' }];
    case 11: return [...mand(), { xpath: '/' + someBox.type, length: someBox.size }];
    case 12: return [...mand(), ...mand()];
    case 13: return [{ xpath: '/uuid', data: [{ offset: 8, value: C2PA_UUID_BYTES }, { offset: 2 ** 40, value: new Uint8Array(1) }] }, { xpath: '/ftyp' }];
    case 14: return [{ xpath: 42 }, ...mand()];
    default: return [{ xpath: '/uuid', data: [{ offset: 8, value: C2PA_UUID_BYTES.subarray(0, 1 + Math.floor(r() * 15)) }] }, { xpath: '/ftyp' }, { xpath: '/' + someBox.type }];
  }
}

/**
 * Rewrites a JPEG/PNG file's c2pa.hash.data with the exclusion list `mk`
 * returns for the container span, hashes the file by the ORACLE's reading of
 * that list, and re-signs. The list names the container's own span, which
 * depends on the store's size, which depends on the list: iterated to the
 * fixpoint. `mask` is null when the oracle calls the list malformed (the
 * hash is then of the whole file, i.e. meaningless). `alg`/`hashLen` let a
 * caller declare a different algorithm.
 */
export function resignHashData(
  kind: 'jpeg' | 'png', seed: Uint8Array, signer: Signer,
  mk: (span: { start: number; length: number }, fileLen: number) => unknown[],
  opts: { alg?: string; hash?: (bytes: Uint8Array, mask: Uint8Array | null) => Uint8Array } = {},
): { file: Uint8Array; span: { start: number; length: number }; exclusions: unknown[]; mask: Uint8Array | null } | null {
  const c = openContainer(kind, seed);
  if (!c) return null;
  const alg = opts.alg ?? 'sha256';
  const hashOf = opts.hash ?? ((b: Uint8Array, mask: Uint8Array | null) => (mask ? sha256Masked(b, mask) : sha256(b)));
  const placeholder = hashOf(new Uint8Array(0), null).length;
  let s0 = manifestSpan(kind, seed)!;
  let span = { start: s0.start, length: s0.end - s0.start };
  let file = seed;
  let ex: unknown[] = [];
  for (let round = 0; round < 8; round++) {
    ex = mk(span, file.length);
    const store = resignStore(c.store, signer, 'c2pa.hash.data', cenc({ exclusions: ex, alg, hash: new Uint8Array(placeholder), name: 'jumbf manifest' }));
    if (!store) return null;
    const next = c.rewrap(store);
    s0 = manifestSpan(kind, next)!;
    if (!s0) return null;
    const ns = { start: s0.start, length: s0.end - s0.start };
    const stable = ns.start === span.start && ns.length === span.length && next.length === file.length;
    file = next;
    span = ns;
    if (stable) break;
  }
  const mask = oracleHashDataMask(ex, file.length, span);
  const store = resignStore(c.store, signer, 'c2pa.hash.data', cenc({ exclusions: ex, alg, hash: hashOf(file, mask), name: 'jumbf manifest' }));
  if (!store) return null;
  const out = c.rewrap(store);
  const fs2 = manifestSpan(kind, out);
  const sameLayout = !!fs2 && fs2.start === span.start && fs2.end - fs2.start === span.length && out.length === file.length;
  return { file: out, span, exclusions: ex, mask: sameLayout ? mask : null };
}

export interface BindingCase {
  out: Uint8Array;
  names: string[];
  /** INTACT is allowed for `out` (oracle). */
  intactAllowed: boolean;
  /** A well-formed binding over unedited media: anything but INTACT is over-strict. */
  expectIntact: boolean;
}

/** Builds one binding-campaign case from a signed seed (null when the seed has no such shape). */
export function bindingCase(kind: Kind, seed: Uint8Array, signer: Signer, r: () => number): BindingCase | null {
  const c = openContainer(kind, seed);
  if (!c) return null;
  const doEdit = r() < 0.75;
  if (kind === 'mp4') {
    const baseBoxes = oracleRootBoxes(seed);
    if (!baseBoxes) return null;
    const ex = bmffExclusions(r, baseBoxes);
    const label = pick(['c2pa.hash.bmff.v2', 'c2pa.hash.bmff.v2', 'c2pa.hash.bmff.v3'], r);
    const enc = (hash: Uint8Array) => cenc({ exclusions: ex, alg: 'sha256', hash, name: 'jumbf manifest' });
    // A v3 label is only a binding if the claim references it: relabel by
    // re-signing under the v2 label (the box the claim references), so the
    // v3 case exercises "label the claim does not reference".
    let store = resignStore(c.store, signer, 'c2pa.hash.bmff.v2', enc(new Uint8Array(32)));
    if (!store) return null;
    let file = c.rewrap(store);
    const boxes = oracleRootBoxes(file);
    if (!boxes) return null;
    const shapeOk = oracleBmffShapeOk(ex);
    const hash = shapeOk ? oracleHashBmff(file, boxes, ex) : sha256(file);
    store = resignStore(c.store, signer, 'c2pa.hash.bmff.v2', enc(hash));
    if (!store) return null;
    file = c.rewrap(store);
    if (label === 'c2pa.hash.bmff.v3') {
      // Rename the (referenced, re-signed) v2 box to v3 without touching the claim.
      const t = parseBoxes(openContainer('mp4', file)!.store);
      const a = superboxes(t).find((x) => x.path[x.path.length - 1] === 'c2pa.hash.bmff.v2');
      if (a) setLabel(a.node, 'c2pa.hash.bmff.v3');
      file = openContainer('mp4', file)!.rewrap(serializeBoxes(t));
    }
    const fboxes = oracleRootBoxes(file)!;
    const manifest = manifestSpan('mp4', file)!;
    const manifestBox = fboxes.find((b) => b.start === manifest.start);
    const policyOk = shapeOk && label === 'c2pa.hash.bmff.v2' && !!manifestBox && oracleBoxExcluded(file, manifestBox, ex as BmffEx[]) &&
      !fboxes.some((b) => b.type === 'mdat' && oracleBoxExcluded(file, b, ex as BmffEx[])) &&
      fboxes.some((b) => !oracleBoxExcluded(file, b, ex as BmffEx[]));
    const names = [`bmff-binding ${label} ${JSON.stringify(ex, (_k, v) => (v instanceof Uint8Array ? `<${v.length}B>` : typeof v === 'bigint' ? `${v}n` : v))}`];
    if (!doEdit) return { out: file, names, intactAllowed: policyOk, expectIntact: policyOk };
    const candidates = fboxes.filter((b) => b.start !== manifest.start && b.size > 8);
    const box = pick(candidates, r);
    const at = box.start + 8 + Math.floor(r() * (box.size - 8));
    const out = new Uint8Array(file);
    out[at] ^= 1 << Math.floor(r() * 8);
    names.push(`edit ${box.type}@${at}`);
    return { out, names, intactAllowed: policyOk && oracleBoxExcluded(file, box, ex as BmffEx[]), expectIntact: false };
  }

  // JPEG / PNG: c2pa.hash.data.
  const caseSeed = Math.floor(r() * 2 ** 32);
  const built = resignHashData(kind, seed, signer, (span, len) => hashDataExclusions(rng(caseSeed), span, len));
  if (!built) return null;
  const { file: finalFile, exclusions: ex, mask } = built;
  const span = { start: built.span.start, end: built.span.start + built.span.length };
  const policyOk = !!mask;
  const names = [`hash.data ${JSON.stringify(ex, (_k, v) => (typeof v === 'bigint' ? `${v}n` : typeof v === 'number' && !Number.isFinite(v) ? String(v) : v))}`];
  if (!doEdit) return { out: finalFile, names, intactAllowed: policyOk, expectIntact: policyOk };
  // Flip one byte outside the container: preferably inside a declared extra
  // exclusion (the allowed path), otherwise anywhere.
  const outside = (i: number) => i < span.start || i >= span.end;
  let at = -1;
  if (mask && r() < 0.4) {
    const inEx: number[] = [];
    for (let i = 0; i < mask.length; i++) if (mask[i] && outside(i)) inEx.push(i);
    if (inEx.length) at = pick(inEx, r);
  }
  if (at < 0) {
    do { at = Math.floor(r() * finalFile.length); } while (!outside(at));
  }
  const out = new Uint8Array(finalFile);
  out[at] ^= 1 << Math.floor(r() * 8);
  names.push(`edit @${at}`);
  return { out, names, intactAllowed: policyOk && !!mask && mask[at] === 1, expectIntact: false };
}

// ---------------------------------------------------------------------------
// Record campaign: hostile shapes inside a signed Source Kit record
// ---------------------------------------------------------------------------

/** A genuine record with every optional block the report reads, signed by `s`. */
export async function richRecord(s: Signer, clean: Uint8Array): Promise<AttestationRecord> {
  const rec = buildRecord({
    assetSha256: sha256Hex(clean), assetBytes: clean.length, mime: 'image/jpeg', kind: 'photo',
    capturedAt: '2026-01-01T00:00:00Z', appVersion: '0.26.0', deviceModel: 'iPhone 15 Pro', platform: 'ios',
    identity: { author: 'Fuzz', organization: 'Fuzz Desk' },
    context: { location: 'redacted', headingDeg: 12, pressureHPa: 1000, altitudeM: 3, motion: null },
    publicKeyBase64: bytesToBase64(s.pub), fingerprint: bytesToHex(sha256(s.pub)),
  });
  const extra = rec as unknown as Record<string, unknown>;
  extra.deviceIntegrity = { emulatorSuspected: false, jailbreakIndicators: ['a'], runtimeInstrumentation: { debuggerAttached: false, injectedLibraries: ['b'] } };
  extra.beacon = { blockHash: '00000000000000000002' + 'ab'.repeat(22), blockHeight: 900000, observedAt: '2026-01-01T00:00:00Z', source: 'fuzz' };
  (extra.context as Record<string, unknown>).poseTrace = { samples: 10, hz: 50 };
  return signRecord(rec, s.sign);
}

const HOSTILE_VALUES: unknown[] = [null, 0, -1, 1e308, '', 'x', [], {}, [1, 'a'], { a: 1 }, true, 'A'.repeat(300)];

/** Replaces one value at a random path of a JSON tree with a value of another type. */
function mutateJson(root: unknown, r: () => number): string {
  const paths: (string | number)[][] = [];
  const walk = (v: unknown, p: (string | number)[]) => {
    if (p.length) paths.push(p);
    if (v && typeof v === 'object') for (const [k, c] of Object.entries(v)) walk(c, [...p, Array.isArray(v) ? Number(k) : k]);
  };
  walk(root, []);
  const path = pick(paths, r);
  let parent = root as Record<string | number, unknown>;
  for (const k of path.slice(0, -1)) parent = parent[k] as Record<string | number, unknown>;
  const key = path[path.length - 1];
  if (r() < 0.15) delete parent[key];
  else parent[key] = structuredClone(pick(HOSTILE_VALUES, r));
  return path.join('.');
}

const RECORD_ROOM = 1024;

/** Telemetry JSON padded with trailing spaces (still JSON) to exactly `len` bytes, or null when it does not fit. */
function paddedJson(value: unknown, len: number): Uint8Array | null {
  const j = utf8ToBytes(JSON.stringify(value));
  if (j.length > len) return null;
  const out = new Uint8Array(len).fill(0x20);
  out.set(j);
  return out;
}

/**
 * A signed photo whose telemetry is `record` with RECORD_ROOM bytes of
 * trailing JSON whitespace reserved, binding re-signed exactly. Hostile
 * records padded to the same length keep the store size, so the binding
 * stays exact and the verdict rests on what the record says.
 */
export async function recordSeed(kind: 'jpeg' | 'png', signer: Signer, record: AttestationRecord): Promise<Seed> {
  const base = kind === 'jpeg' ? await signedJpeg(signer) : await signedPng(signer);
  const c = openContainer(kind, base)!;
  const len = utf8ToBytes(JSON.stringify(record)).length + RECORD_ROOM;
  const store = resignStore(c.store, signer, 'com.verify.telemetry', paddedJson(record, len)!)!;
  const grown = c.rewrap(store);
  const fixed = resignHashData(kind, grown, signer, (span) => [{ start: span.start, length: span.length }])!;
  return { kind, name: `${kind}+record`, bytes: fixed.file };
}

/** A record-campaign case: the telemetry replaced by a hostile record of the same byte length, claim re-signed. */
export async function recordCase(sd: Seed, signer: Signer, base: AttestationRecord, r: () => number): Promise<{ out: Uint8Array; names: string[]; sameSize: boolean; signedFieldChanged: boolean } | null> {
  const rec = structuredClone(base) as unknown as Record<string, unknown>;
  const names: string[] = [];
  const n = 1 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) names.push(mutateJson(rec, r));
  let body: unknown = rec;
  let resigned = false;
  if (r() < 0.5) {
    // Re-sign the record itself so its own signature holds and the report
    // reads every field as signed. canonicalize may refuse a hostile shape.
    try { body = await signRecord(rec as unknown as AttestationRecord, signer.sign); names.push('record-resigned'); resigned = true; } catch { /* keep unsigned */ }
  }
  // Did a field the record signature covers change? (signedPayload leaves
  // out signature, ots, pqSignature, stereo, videoStereo.)
  const covered = (x: unknown) => {
    const { signature: _a, ots: _b, pqSignature: _c, stereo: _d, videoStereo: _e, ...rest } = x as Record<string, unknown>;
    return JSON.stringify(rest);
  };
  const signedFieldChanged = !resigned && covered(rec) !== covered(base);
  const c = openContainer(sd.kind, sd.bytes);
  if (!c) return null;
  const tel = superboxes(parseBoxes(c.store)).find((x) => x.path[x.path.length - 1] === 'com.verify.telemetry');
  const len = tel?.node.children?.[1]?.content.length ?? 0;
  const padded = paddedJson(body, len);
  const store = resignStore(c.store, signer, 'com.verify.telemetry', padded ?? utf8ToBytes(JSON.stringify(body)));
  if (!store) return null;
  return { out: c.rewrap(store), names, sameSize: padded !== null, signedFieldChanged };
}

// ---------------------------------------------------------------------------
// DER campaign
// ---------------------------------------------------------------------------

export interface DerSeeds {
  token: Uint8Array;
  message: Uint8Array;
  /** Byte ranges of the token that a signature covers (TSTInfo, signedAttrs, signature value). */
  tokenSigned: [number, number][];
  leaf: Uint8Array;
  ca: Uint8Array;
  /** The leaf's TBSCertificate and signature value ranges. */
  leafSigned: [number, number][];
}

export function loadDerSeeds(): DerSeeds {
  const fx = (n: string) => new Uint8Array(readFileSync(new URL(`../tests/fixtures/${n}`, import.meta.url)));
  const token = fx('token.der');
  const message = fx('message.bin');
  // ContentInfo → [0] → SignedData { version, digestAlgs, encap, [0] certs?, [1] crls?, signerInfos }
  const abs = (parent: Uint8Array, child: Uint8Array) => child.byteOffset - parent.byteOffset;
  const ci = readTlv(token, 0);
  const sd = readTlv(readTlv(ci.content, readTlv(ci.content, 0).next).content, 0);
  let o = readTlv(sd.content, readTlv(sd.content, 0).next).next;
  const encap = readTlv(sd.content, o); o = encap.next;
  const tst = readTlv(readTlv(encap.content, readTlv(encap.content, 0).next).content, 0);
  let signerInfos = readTlv(sd.content, o);
  while (signerInfos.tag !== 0x31) signerInfos = readTlv(sd.content, signerInfos.next);
  const si = readTlv(signerInfos.content, 0);
  let so = 0;
  const ranges: [number, number][] = [[abs(token, tst.content), abs(token, tst.content) + tst.content.length]];
  while (so < si.content.length) {
    const f = readTlv(si.content, so);
    if (f.tag === 0xa0) ranges.push([abs(token, f.full), abs(token, f.full) + f.full.length]);
    if (f.tag === 0x04) ranges.push([abs(token, f.content), abs(token, f.content) + f.content.length]);
    so = f.next;
  }
  const leaf = fx('leaf.crt.der');
  const cert = readTlv(leaf, 0);
  const tbs = readTlv(cert.content, 0);
  const sig = readTlv(cert.content, readTlv(cert.content, tbs.next).next);
  return {
    token, message, tokenSigned: ranges, leaf, ca: fx('ca.crt.der'),
    leafSigned: [[abs(leaf, tbs.full), abs(leaf, tbs.full) + tbs.full.length], [abs(leaf, sig.content) + 1, abs(leaf, sig.content) + sig.content.length]],
  };
}

function flipBytes(b: Uint8Array, r: () => number): { out: Uint8Array; at: number[] } {
  const out = new Uint8Array(b);
  const at: number[] = [];
  const n = 1 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) {
    const p = Math.floor(r() * out.length);
    const mask = 1 << Math.floor(r() * 8);
    out[p] ^= mask;
    at.push(p);
  }
  // Two flips of the same bit cancel; report only positions that differ.
  return { out, at: [...new Set(at)].filter((p) => out[p] !== b[p]) };
}

const inRanges = (p: number, rs: [number, number][]) => rs.some(([a, z]) => p >= a && p < z);

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/** Wall-clock budget for one verification before the watchdog kills the run. */
const HANG_MS = 10_000;
/** Reported (not fatal) when one verification is this slow. */
const SLOW_MS = 2_000;

async function verify(kind: Kind, bytes: Uint8Array): Promise<string> {
  const rep = kind === 'mp4' ? await verifyVideoBytes(bytes) : await verifyPhotoBytes(bytes);
  return rep.verdict;
}

export interface Seed { kind: Kind; name: string; bytes: Uint8Array }
export interface RecordSeeds { base: AttestationRecord; seeds: Seed[] }

export async function buildRecordSeeds(s: Signer): Promise<RecordSeeds> {
  const base = await richRecord(s, syntheticJpeg());
  return { base, seeds: [await recordSeed('jpeg', s, base), await recordSeed('png', s, base)] };
}

/** One iteration. Returns its outcome; never throws (a throw is a CRASH outcome). */
export async function runIteration(seed: number, iter: number, seeds: Seed[], signer: Signer, der: DerSeeds, records: RecordSeeds | null = null): Promise<{ campaign: string; verdict: string; finding: string | null; note: string | null; ms: number }> {
  const r = rng((seed ^ Math.imul(iter + 1, 0x9e3779b1)) >>> 0);
  const slot = iter % 10;
  const tag = `seed=${seed} iter=${iter}`;
  const t0 = Date.now();
  const done = (campaign: string, verdict: string, finding: string | null, note: string | null = null) =>
    ({ campaign, verdict, finding, note, ms: Date.now() - t0 });

  if (slot === 9) {
    // DER: half tokens, half certificate chains.
    if (r() < 0.5) {
      const { out, at } = flipBytes(der.token, r);
      let res;
      try { res = verifyTimestampToken(out, der.message); } catch (e) { return done('der', 'CRASH', `CRASH ${tag} der-token flips@${at}: ${(e as Error)?.message}`); }
      const signedHit = at.some((p) => inRanges(p, der.tokenSigned));
      if (res.tokenValid && signedHit) return done('der', 'VALID', `FALSE-VALID ${tag} der-token flips@${at} (inside signed DER)`);
      return done('der', res.tokenValid ? 'token-valid' : res.checked ? 'token-invalid' : 'token-unchecked', null);
    }
    const { out, at } = flipBytes(der.leaf, r);
    let res;
    try { res = verifyChain([out, der.ca], [], null); } catch (e) { return done('der', 'CRASH', `CRASH ${tag} der-chain flips@${at}: ${(e as Error)?.message}`); }
    const signedHit = at.some((p) => inRanges(p, der.leafSigned));
    if (res.linksValid && signedHit) return done('der', 'VALID', `FALSE-VALID ${tag} der-chain flips@${at} (inside the leaf's signed TBS / signature)`);
    return done('der', res.linksValid ? 'chain-valid' : 'chain-invalid', null);
  }

  if (slot === 8 && records) {
    const sd = records.seeds[(iter >> 3) % records.seeds.length];
    let rc: Awaited<ReturnType<typeof recordCase>>;
    try { rc = await recordCase(sd, signer, records.base, r); } catch (e) { return done('record', 'MUTATOR-ERROR', `MUTATOR-ERROR ${tag} ${sd.name}: ${(e as Error)?.message}`); }
    if (!rc) return done('record', 'skip', null);
    let rep: Awaited<ReturnType<typeof verifyPhotoBytes>>;
    try { rep = await verifyPhotoBytes(rc.out); } catch (e) { return done('record', 'CRASH', `CRASH ${tag} ${sd.name} record[${rc.names.join(', ')}]: ${(e as Error)?.message}`); }
    // A signed record field changed without re-signing the record: the
    // record must not stand behind an INTACT verdict.
    if (rep.verdict === 'INTACT' && rep.record && rc.signedFieldChanged) {
      return done('record', rep.verdict, `FALSE-INTACT ${tag} ${sd.name} record[${rc.names.join(', ')}] (unsigned record change)`);
    }
    return done('record', `${rc.sameSize ? rep.verdict : `${rep.verdict}(resized)`}${rep.record ? '' : '/no-record'}`, null);
  }

  if (slot >= 6) {
    const sd = seeds.filter((x) => !x.name.includes('+tsa'))[(iter >> 1) % seeds.filter((x) => !x.name.includes('+tsa')).length];
    let bc: BindingCase | null;
    try { bc = bindingCase(sd.kind, sd.bytes, signer, r); } catch (e) { return done('binding', 'MUTATOR-ERROR', `MUTATOR-ERROR ${tag} ${sd.name}: ${(e as Error)?.stack}`); }
    if (!bc) return done('binding', 'skip', null);
    let verdict: string;
    try { verdict = await verify(sd.kind, bc.out); } catch (e) { return done('binding', 'CRASH', `CRASH ${tag} ${sd.name} [${bc.names.join(' > ')}]: ${(e as Error)?.message}`); }
    if (verdict === 'INTACT' && !bc.intactAllowed) return done('binding', verdict, `FALSE-INTACT ${tag} ${sd.name} [${bc.names.join(' > ')}]`);
    if (bc.expectIntact && verdict !== 'INTACT') return done('binding', verdict, null, `FALSE-RED ${tag} ${sd.name} → ${verdict} [${bc.names.join(' > ')}]`);
    return done('binding', verdict, null);
  }

  const sd = seeds[iter % seeds.length];
  let m: Mutant;
  try { m = mutate(sd.kind, sd.bytes, r); } catch (e) { return done('structural', 'MUTATOR-ERROR', `MUTATOR-ERROR ${tag} ${sd.name}: ${(e as Error)?.message}`); }
  let verdict: string;
  try { verdict = await verify(sd.kind, m.out); } catch (e) { return done('structural', 'CRASH', `CRASH ${tag} ${sd.name} [${m.names.join(' > ')}]: ${(e as Error)?.message}`); }
  const changed = m.out.length !== sd.bytes.length || m.out.some((v, i) => v !== sd.bytes[i]);
  if (verdict === 'INTACT' && changed) {
    if (allowedDiff(sd.kind, sd.bytes, m.out)) return done('structural', 'INTACT(container-only)', null);
    return done('structural', verdict, `FALSE-INTACT ${tag} ${sd.name} [${m.names.join(' > ')}] len ${sd.bytes.length}→${m.out.length}`);
  }
  return done('structural', verdict, null);
}

/** A watchdog on its own thread: the fuzz loop is synchronous inside each verification, so only another thread can see it stall. */
function startWatchdog(seed: number, hangMs: number): Int32Array {
  const hb = new Int32Array(new SharedArrayBuffer(8));
  const w = new Worker(`
    const { workerData } = require('node:worker_threads');
    const hb = new Int32Array(workerData.sab);
    let last = -1, since = Date.now();
    setInterval(() => {
      const v = Atomics.load(hb, 0);
      if (v !== last) { last = v; since = Date.now(); return; }
      if (Date.now() - since > workerData.hangMs) {
        process.stderr.write('\\nHANG seed=' + workerData.seed + ' iter=' + v + ': one verification ran over ' + workerData.hangMs + ' ms (replay: --replay ' + workerData.seed + ' ' + v + ')\\n');
        process.kill(process.pid, 'SIGKILL');
      }
    }, 200);
  `, { eval: true, workerData: { sab: hb.buffer, hangMs, seed } });
  w.unref();
  return hb;
}

async function startCoverage(): Promise<Session> {
  const session = new Session();
  session.connect();
  await session.post('Profiler.enable');
  await session.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
  return session;
}

/**
 * Share of each verifier source's (transpiled) bytes that executed, from
 * V8's precise block coverage. Ranges nest; painting them largest-first lets
 * the innermost count win (the method c8 uses). A function V8 never compiled
 * is covered by its parent's zero-count range, so it counts as not run.
 */
async function reportCoverage(session: Session): Promise<void> {
  const { result } = await session.post('Profiler.takePreciseCoverage') as {
    result: { url: string; functions: { functionName: string; ranges: { startOffset: number; endOffset: number; count: number }[] }[] }[];
  };
  const targets = /archive\/handrolled-verifier\/[^/]+\.ts$|src\/lib\/(x509|rfc3161|der)\.ts$/;
  console.log('  coverage (V8 precise, share of transpiled source bytes executed):');
  for (const script of result.filter((x) => targets.test(x.url)).sort((a, b) => a.url.localeCompare(b.url))) {
    const ranges = script.functions.flatMap((f) => f.ranges).sort((a, b) => (b.endOffset - b.startOffset) - (a.endOffset - a.startOffset));
    const size = Math.max(0, ...ranges.map((x) => x.endOffset));
    const painted = new Int8Array(size).fill(-1);
    for (const rg of ranges) painted.fill(rg.count > 0 ? 1 : 0, rg.startOffset, rg.endOffset);
    let run = 0, all = 0;
    for (const v of painted) { if (v >= 0) all++; if (v === 1) run++; }
    const name = script.url.replace(/^.*?(archive|src)\//, '$1/');
    console.log(`    ${name.padEnd(48)} ${all ? ((100 * run) / all).toFixed(1).padStart(5) : '  –  '}% of ${all} bytes`);
  }
}

export async function buildSeeds(s: Signer): Promise<Seed[]> {
  return [
    { kind: 'jpeg', name: 'jpeg', bytes: await signedJpeg(s) },
    { kind: 'jpeg', name: 'jpeg+tsa', bytes: await signedJpeg(s, { tokens: true }) },
    { kind: 'png', name: 'png', bytes: await signedPng(s) },
    { kind: 'mp4', name: 'mp4', bytes: await signedMp4(s) },
    { kind: 'mp4', name: 'mp4-frag', bytes: await signedFragmentedMp4(s) },
    // The pre-C2PA format older builds wrote, still verified on the legacy path.
    { kind: 'jpeg', name: 'jpeg-legacy', bytes: embedManifest(syntheticJpeg(), utf8ToBytes(JSON.stringify(await richRecord(s, syntheticJpeg())))) },
  ];
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const argOf = (k: string, d: number) => { const i = argv.indexOf(k); return i >= 0 ? Number(argv[i + 1]) : d; };
  const seconds = argOf('--seconds', 120);
  const seed = argOf('--seed', 0x5eed) >>> 0;
  const replayAt = argv.indexOf('--replay');

  // Coverage starts before any verifier code is compiled, so every function
  // carries block counters; the counters are reset once the seeds are built,
  // so only the fuzzing counts.
  const coverage = argv.includes('--coverage') ? await startCoverage() : null;
  const s = await makeSigner('A');
  const seeds = await buildSeeds(s);
  const der = loadDerSeeds();
  const record = await buildRecordSeeds(s);
  for (const sd of [...seeds, ...record.seeds]) {
    const v = await verify(sd.kind, sd.bytes);
    if (v !== 'INTACT') { console.error(`seed ${sd.name} is not INTACT (${v}) — fixture broken`); process.exit(2); }
  }
  if (!verifyTimestampToken(der.token, der.message).tokenValid || !verifyChain([der.leaf, der.ca], [], null).linksValid) {
    console.error('DER fixtures do not verify — fixture broken'); process.exit(2);
  }

  if (replayAt >= 0) {
    const rs = Number(argv[replayAt + 1]) >>> 0;
    const ri = Number(argv[replayAt + 2]);
    const out = await runIteration(rs, ri, seeds, s, der, record);
    console.log(JSON.stringify(out, null, 2));
    process.exit(out.finding ? 1 : 0);
  }

  if (coverage) await coverage.post('Profiler.takePreciseCoverage'); // reset: seed construction does not count
  const hb = startWatchdog(seed, HANG_MS);
  const deadline = Date.now() + seconds * 1000;
  const verdicts: Record<string, Record<string, number>> = {};
  const findings: string[] = [];
  const notes: string[] = [];
  let iter = 0, slow = 0;
  while (Date.now() < deadline) {
    Atomics.store(hb, 0, iter);
    const out = await runIteration(seed, iter, seeds, s, der, record);
    (verdicts[out.campaign] ??= {})[out.verdict] = (verdicts[out.campaign][out.verdict] ?? 0) + 1;
    if (out.finding) findings.push(out.finding);
    if (out.note) notes.push(out.note);
    if (out.ms > SLOW_MS) { slow++; findings.push(`SLOW (${out.ms} ms) seed=${seed} iter=${iter} ${out.campaign}`); }
    iter++;
  }

  console.log(`\nfuzz-verifier: seed=${seed} iterations=${iter} in ${seconds}s`);
  for (const [campaign, v] of Object.entries(verdicts).sort()) {
    console.log(`  ${campaign.padEnd(10)} ${Object.entries(v).sort().map(([k, n]) => `${k}=${n}`).join(' ')}`);
  }
  const count = (p: string) => findings.filter((f) => f.startsWith(p)).length;
  console.log(`  findings: false-intact=${count('FALSE-INTACT')} false-valid=${count('FALSE-VALID')} crashes=${count('CRASH')} mutator-errors=${count('MUTATOR-ERROR')} slow=${slow}`);
  console.log(`  notes: false-red (well-formed binding not read INTACT)=${notes.length}`);
  if (coverage) await reportCoverage(coverage);
  const uniq = [...new Set(findings)];
  for (const f of uniq.slice(0, 40)) console.log('  ' + f);
  if (uniq.length > 40) console.log(`  … ${uniq.length - 40} more`);
  for (const n of [...new Set(notes)].slice(0, 10)) console.log('  ' + n);
  process.exit(uniq.length > 0 ? 1 : 0);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  await main();
}

// Keep the CBOR encoder import live for callers that build hostile assertion bodies.
export { cborEncode };
