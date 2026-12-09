// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Keys-and-anchoring audit regressions. Run: npx tsx scripts/test-audit-keys.mts
 *
 *   Fix 9   ML-DSA key in the Secure Enclave: custody committed, every
 *           Enclave signature checked under noble with the record context,
 *           a framing mismatch costs the custody and never a record, a
 *           locked keychain never re-enrolls, re-enrollment is a new
 *           fingerprint and says which one it replaced
 *   Fix 10  assignment captures sign with their own ML-DSA key: one per
 *           assignment, independent of the device key, retired with the
 *           P-256 assignment key
 *   Fix 11  archive re-anchoring: full records (both signatures) in an
 *           RFC 6962-shaped tree, leaf/node and leaf-kind separation, the
 *           anchor digest bound to the root, receipt substitution refused,
 *           batches retried until confirmed, the Settings count
 *   Fix 17  the App Attest attestation object rides the same trees
 *   also    claim-layer custody is the block's; device-key rotation
 *           destroys the PQ key
 *
 * Offline. A fake "native" ML-DSA signer stands in for CryptoKit: it signs
 * with noble, with or without the FIPS 204 context, so both the matching and
 * the mismatching framing are exercised. Native modules are replaced with an
 * inert in-memory stub for this process only.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import Module from 'node:module';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { p256 } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { randomBytes } from '@noble/hashes/utils';
import { bytesToBase64, bytesToHex, base64ToBytes, concatBytes, hexToBytes, utf8ToBytes } from '../src/lib/bytes';
import { buildRecord, type AttestationRecord } from '../src/provenance/manifest';
import { signRecord, verifyRecordSignature, payloadBytes } from '../src/lib/sign';
import { pqFingerprint, pqKeyPairFromSeed, pqPublicBlock, pqVerify, PQ_CONTEXT_LABEL, PQ_SIZES } from '../src/lib/pq';
import {
  enclavePqSigner, softwarePqSigner, pqBlockFor, pqEnrollmentSelfTest, pqSignRecordOrDrop, withPqSignature,
  selectCapturePqSigner, PQ_ENROLLMENT_PROBE, type PqSigner,
} from '../src/lib/pqSigner';
import {
  recordLeafHash, recordLeafContent, attestationLeafHash, nodeHash, merkleRoot, inclusionPath, rootFromPath, anchorDigest,
  verifyRecordArchiveAnchor, verifyAttestationArchiveAnchor, createArchiveAnchorer, archiveAnchorLine,
  ARCHIVE_ANCHOR_FORMAT, type ArchiveInclusionProof, type StoredArchive,
} from '../src/lib/archiveAnchor';
import { buildPendingReceipt, wrapBareTimestamp } from '../src/lib/ots';

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail = ''): void {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failures.push(name); console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`); }
}
async function rejects(p: Promise<unknown>): Promise<boolean> {
  try { await p; return false; } catch { return true; }
}

// --- fixtures -------------------------------------------------------------

const CTX = utf8ToBytes(PQ_CONTEXT_LABEL);
const devPriv = p256.utils.randomPrivateKey();
const devPub = p256.getPublicKey(devPriv, false);
const devSign = async (d: Uint8Array) => p256.sign(d, devPriv, { lowS: true }).toDERRawBytes();

function freshRecord(): AttestationRecord {
  return buildRecord({
    assetSha256: bytesToHex(randomBytes(32)), assetBytes: 1234, mime: 'image/jpeg', kind: 'photo',
    capturedAt: '2026-12-08T12:00:00.000Z', appVersion: '0.26.0', deviceModel: 'iPhone', platform: 'ios',
    identity: 'redacted', context: {} as AttestationRecord['context'],
    publicKeyBase64: bytesToBase64(devPub), fingerprint: bytesToHex(sha256(devPub)),
  });
}

/** A stand-in for CryptoKit SecureEnclave.MLDSA65: noble underneath, framing selectable. */
function fakeEnclave(framing: 'fips204-context' | 'no-context' | 'wrong-context' = 'fips204-context') {
  let key: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
  let generated = 0;
  return {
    get generated() { return generated; },
    hasKey: () => key !== null,
    generate(): Uint8Array {
      generated++;
      const kp = ml_dsa65.keygen(randomBytes(32));
      key = { publicKey: new Uint8Array(kp.publicKey), secretKey: new Uint8Array(kp.secretKey) };
      return key.publicKey;
    },
    sign(message: Uint8Array): Uint8Array {
      if (!key) throw new Error('no key');
      if (framing === 'no-context') return new Uint8Array(ml_dsa65.sign(message, key.secretKey));
      if (framing === 'wrong-context') return new Uint8Array(ml_dsa65.sign(message, key.secretKey, { context: utf8ToBytes('other') }));
      return new Uint8Array(ml_dsa65.sign(message, key.secretKey, { context: CTX }));
    },
    delete() { key = null; },
    read(): { kind: 'key'; publicKey: Uint8Array } | { kind: 'none' } {
      return key ? { kind: 'key', publicKey: key.publicKey } : { kind: 'none' };
    },
  };
}

// ===========================================================================
console.log('\n— Fix 9: Enclave ML-DSA signer —');
{
  const fe = fakeEnclave();
  const pub = fe.generate();
  const s = enclavePqSigner(pub, '2026-12-08T00:00:00Z', fe.sign);
  check('Enclave signer reports custody secure-enclave', s.custody === 'secure-enclave');
  check('fingerprint is SHA-256 of the key it holds', s.fingerprint === pqFingerprint(pub));
  const msg = utf8ToBytes('{"payload":1}');
  const sig = await s.sign(msg);
  check('Enclave signature verifies under noble with the record context', pqVerify(pub, msg, sig) && sig.length === PQ_SIZES.signature);
  check('the same signature does not verify without the context (context is load-bearing)', !ml_dsa65.verify(sig, msg, pub));

  const noCtx = fakeEnclave('no-context');
  const s2 = enclavePqSigner(noCtx.generate(), 'x', noCtx.sign);
  check('a signer that ignores the context is refused at sign time', await rejects(s2.sign(msg)));
  const probe = await pqEnrollmentSelfTest(s2);
  check('enrollment self-test names the framing mismatch', !!probe && /context/i.test(probe), String(probe));
  const wrong = fakeEnclave('wrong-context');
  check('a signer under another context is refused', !!(await pqEnrollmentSelfTest(enclavePqSigner(wrong.generate(), 'x', wrong.sign))));
  check('a public key of the wrong length is refused', (() => { try { enclavePqSigner(new Uint8Array(1000), 'x', fe.sign); return false; } catch { return true; } })());
  check('probe message cannot pass for a record payload (not JSON)', PQ_ENROLLMENT_PROBE[0] !== 0x7b);
}

console.log('\n— Fix 9: custody committed in the record; failure drops the key, never ships a stripped layer —');
{
  const fe = fakeEnclave();
  const signer = enclavePqSigner(fe.generate(), '2026-12-08T00:00:00Z', fe.sign);
  const rec = freshRecord();
  rec.pqKey = pqBlockFor(signer);
  rec.pqScope = 'record';
  check('pqBlockFor commits the signer custody', rec.pqKey.custody === 'secure-enclave');
  const pqSig = await pqSignRecordOrDrop(rec, signer);
  const signed = withPqSignature(await signRecord(rec, devSign), pqSig);
  const v = verifyRecordSignature(signed);
  check('classical + Enclave PQ both verify', v.signatureValid && !!v.pq?.signatureValid && v.pq.custody === 'secure-enclave', JSON.stringify(v.pq));
  const relabeled = { ...signed, pqKey: { ...signed.pqKey!, custody: 'software' as const } };
  check('custody cannot be relabeled after signing (classical signature breaks)', !verifyRecordSignature(relabeled).signatureValid);

  // Failure path: an Enclave whose framing is wrong.
  const bad = fakeEnclave('no-context');
  const badSigner = enclavePqSigner(bad.generate(), 'x', bad.sign);
  const rec2 = freshRecord();
  rec2.pqKey = pqBlockFor(badSigner);
  let reason = '';
  const sig2 = await pqSignRecordOrDrop(rec2, badSigner, (r) => { reason = r; });
  const signed2 = withPqSignature(await signRecord(rec2, devSign), sig2);
  const v2 = verifyRecordSignature(signed2);
  check('a failed PQ signature drops the committed key before the classical signature', sig2 === null && signed2.pqKey === null && !!reason);
  check('… so the record reads classical-only, not stripped', v2.signatureValid && v2.pq === null);

  // A committed block that does not describe the signer is refused.
  const rec3 = freshRecord();
  const other = softwarePqSigner({ ...pqKeyPairFromSeed(randomBytes(32)), enrolledAt: 'x' });
  rec3.pqKey = pqBlockFor(other);
  check('a block for another key is never signed under this one', (await pqSignRecordOrDrop(rec3, signer)) === null && rec3.pqKey === null);
  const rec4 = freshRecord();
  rec4.pqKey = { ...pqBlockFor(signer), custody: 'software' };
  check('a block claiming another custody is never signed', (await pqSignRecordOrDrop(rec4, signer)) === null && rec4.pqKey === null);
}

console.log('\n— adversarial: fingerprint label vs key —');
{
  const kp = pqKeyPairFromSeed(randomBytes(32));
  const s = softwarePqSigner({ ...kp, enrolledAt: 'x' });
  const rec = freshRecord();
  rec.pqKey = { ...pqPublicBlock(kp.publicKey, 'x', 'software'), fingerprint: '00'.repeat(32) };
  const sig = bytesToBase64(await s.sign(payloadBytes(rec)));
  const signed = { ...(await signRecord(rec, devSign)), pqSignature: sig };
  const v = verifyRecordSignature(signed);
  check('a block whose fingerprint is not its key hash is not counted verified', v.signatureValid && !!v.pq && !v.pq.keyFingerprintMatches && !v.pq.signatureValid);
}

// --- native-module stub for the modules under test -------------------------
const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sk-keys-stub-'));
const stubPath = path.join(stubDir, 'stub.cjs');
fs.writeFileSync(stubPath, `const mem=globalThis.__skMem||(globalThis.__skMem=new Map());
function any(){ const f=function(){return null}; return new Proxy(f,{get:(t,p)=> p==='then'?undefined: p===Symbol.toPrimitive?()=>'':any(), apply:()=>null, construct:()=>any()}); }
module.exports=new Proxy({ __esModule:true, default:{}, Platform:{OS:'ios',Version:'26.1',select:(o)=>o.ios}, NativeModules:{},
 requireNativeModule:()=>({}), requireOptionalNativeModule:()=>null, WHEN_UNLOCKED_THIS_DEVICE_ONLY:0, documentDirectory:'mem://',
 getItemAsync:async(k)=>mem.get(k)??null, setItemAsync:async(k,v)=>{mem.set(k,v)}, deleteItemAsync:async(k)=>{mem.delete(k)},
},{get:(t,p)=> p in t ? t[p] : any()});`);
const M = Module as unknown as { _resolveFilename: (r: string, ...a: unknown[]) => string };
const origResolve = M._resolveFilename;
M._resolveFilename = function (this: unknown, req: string, ...rest: unknown[]) {
  if (/^(react-native|expo|@react-native|@expo|@react-native-async-storage)/.test(req)) return stubPath;
  return origResolve.call(this, req, ...rest);
};
const secureMem = ((globalThis as unknown as { __skMem?: Map<string, string> }).__skMem ??= new Map<string, string>());

// ===========================================================================
console.log('\n— Fix 9: key store custody, re-enrollment, refusal, locked keychain —');
{
  const { createPqKeyStore, pqKeyStatusLine, pqListingStale } = await import('../src/lib/pqKeyStore');
  type Deps = Parameters<typeof createPqKeyStore>[0];
  function makeDeps(opts: { enclave: ReturnType<typeof fakeEnclave> | null; os?: string; kv?: Map<string, string>; lockedReads?: { on: boolean }; readError?: { on: boolean } }) {
    const kv = opts.kv ?? new Map<string, string>();
    const deps: Deps = {
      kv: {
        get: async (k) => { if (opts.lockedReads?.on) throw new Error('errSecInteractionNotAllowed'); return kv.get(k) ?? null; },
        set: async (k, v) => { if (opts.lockedReads?.on) throw new Error('locked'); kv.set(k, v); },
        del: async (k) => { kv.delete(k); },
      },
      enclave: {
        available: () => opts.enclave !== null,
        read: () => (opts.readError?.on ? { kind: 'error', reason: 'locked' } : opts.enclave ? opts.enclave.read() : { kind: 'none' }),
        generate: () => { if (!opts.enclave) throw new Error('unavailable'); return opts.enclave.generate(); },
        sign: (m) => { if (!opts.enclave) throw new Error('unavailable'); return opts.enclave.sign(m); },
        delete: () => opts.enclave?.delete(),
      },
      os: () => opts.os ?? 'ios 26.1',
      now: () => new Date().toISOString(),
      seed: () => randomBytes(32),
    };
    return { deps, kv };
  }

  // No Enclave: software custody, stable across launches.
  const a = makeDeps({ enclave: null });
  const swSigner = await createPqKeyStore(a.deps).getOrCreate();
  const swAgain = await createPqKeyStore(a.deps).getOrCreate();
  check('without the Enclave: software custody', swSigner.custody === 'software');
  check('software key is stable across launches', swSigner.fingerprint === swAgain.fingerprint);

  // Upgrade to an OS with the Enclave: one-time re-enrollment.
  const fe = fakeEnclave();
  const b = makeDeps({ enclave: fe, kv: a.kv });
  const store = createPqKeyStore(b.deps);
  const hw = await store.getOrCreate();
  check('with the Enclave: custody secure-enclave', hw.custody === 'secure-enclave');
  check('re-enrollment is a new PQ fingerprint', hw.fingerprint !== swSigner.fingerprint);
  check('the software seed is deleted once the Enclave key enrolls', !b.kv.has('verify_pq_seed_v1'));
  const info = await store.info();
  check('enrollment info names the replaced identity', info?.custody === 'secure-enclave' && info.replaced?.fingerprint === swSigner.fingerprint && info.replaced.custody === 'software');
  const line = pqKeyStatusLine(info, null) ?? '';
  check('Settings line says it moved and that earlier captures keep verifying', /Secure Enclave/.test(line) && /new post-quantum fingerprint/.test(line) && /earlier captures keep verifying/.test(line), line);
  check('a website listing the pre-move key is flagged stale', pqListingStale(hw.fingerprint, swSigner.fingerprint.toUpperCase()) && !pqListingStale(hw.fingerprint, hw.fingerprint) && !pqListingStale(hw.fingerprint, null));
  const hwAgain = await createPqKeyStore(b.deps).getOrCreate();
  check('the Enclave key is reused on the next launch (no churn)', hwAgain.fingerprint === hw.fingerprint && fe.generated === 1);
  const rec = freshRecord();
  rec.pqKey = pqBlockFor(hwAgain);
  const sig = await pqSignRecordOrDrop(rec, hwAgain);
  check('Enclave-held key signs a record that noble verifies', !!sig && verifyRecordSignature(withPqSignature(await signRecord(rec, devSign), sig)).pq?.signatureValid === true);

  // Locked keychain: a read that fails is not "absent".
  const locked = { on: true };
  const c = makeDeps({ enclave: fe, kv: b.kv, lockedReads: locked });
  const before = fe.generated;
  check('a locked keychain rejects (capture seals classical-only) …', await rejects(createPqKeyStore(c.deps).getOrCreate()));
  check('… and never enrolls a new key', fe.generated === before && b.kv.get('verify_pq_enclave_v1')!.includes(hw.fingerprint));
  const readErr = { on: true };
  const c2 = makeDeps({ enclave: fe, kv: b.kv, readError: readErr });
  check('an Enclave read error rejects without re-enrolling', (await rejects(createPqKeyStore(c2.deps).getOrCreate())) && fe.generated === before);
  locked.on = false;

  // Lost Enclave key: a new identity, said so.
  fe.delete();
  const lostStore = createPqKeyStore(b.deps);
  const fresh = await lostStore.getOrCreate();
  const lostInfo = await lostStore.info();
  check('a lost Enclave key re-enrolls with a new fingerprint', fresh.custody === 'secure-enclave' && fresh.fingerprint !== hw.fingerprint);
  check('… recording the Enclave identity it replaced', lostInfo?.replaced?.fingerprint === hw.fingerprint && lostInfo.replaced.custody === 'secure-enclave');

  // Incompatible framing: refusal remembered per OS version.
  const incompatible = fakeEnclave('no-context');
  const d = makeDeps({ enclave: incompatible, os: 'ios 26.0' });
  const dSigner = await createPqKeyStore(d.deps).getOrCreate();
  check('an Enclave key failing the probe falls back to software custody', dSigner.custody === 'software');
  check('… and the failed Enclave key is deleted', !incompatible.hasKey());
  check('… and the refusal is recorded with the OS version', JSON.parse(d.kv.get('verify_pq_enclave_refused_v1') ?? '{}').os === 'ios 26.0');
  const gen = incompatible.generated;
  const dAgain = await createPqKeyStore(d.deps).getOrCreate();
  check('same OS: enrollment is not retried', incompatible.generated === gen && dAgain.fingerprint === dSigner.fingerprint);
  const refusedLine = pqKeyStatusLine(await createPqKeyStore(d.deps).info(), await createPqKeyStore(d.deps).refusal()) ?? '';
  check('Settings line says software, and why', /software key/.test(refusedLine) && /did not pass its check/.test(refusedLine), refusedLine);
  const fixedOs = fakeEnclave();
  const e = makeDeps({ enclave: fixedOs, os: 'ios 26.2', kv: d.kv });
  const eSigner = await createPqKeyStore(e.deps).getOrCreate();
  check('after an OS update, enrollment is retried and succeeds', eSigner.custody === 'secure-enclave' && fixedOs.generated === 1);

  // deleteAll: rotation gives a new key in either custody.
  const f = makeDeps({ enclave: fakeEnclave() });
  const fStore = createPqKeyStore(f.deps);
  const k1 = await fStore.getOrCreate();
  await fStore.deleteAll();
  const k2 = await fStore.getOrCreate();
  check('deleteAll → next key has a new fingerprint (Enclave)', k1.fingerprint !== k2.fingerprint);
  const g = makeDeps({ enclave: null });
  const gStore = createPqKeyStore(g.deps);
  const g1 = await gStore.getOrCreate();
  await gStore.deleteAll();
  check('deleteAll → next key has a new fingerprint (software)', g1.fingerprint !== (await gStore.getOrCreate()).fingerprint);
}

console.log('\n— device-key rotation destroys the PQ key —');
{
  const { getOrCreatePqKey } = await import('../src/lib/pqKeyStore');
  let rotated = false;
  let before = '';
  let after = '';
  try {
    before = (await getOrCreatePqKey()).fingerprint;
    const { regenerateDeviceKey } = await import('../src/lib/deviceKey');
    await regenerateDeviceKey();
    after = (await getOrCreatePqKey()).fingerprint;
    rotated = true;
  } catch (e) {
    console.log(`    (deviceKey could not load under the stub: ${e instanceof Error ? e.message : String(e)})`);
  }
  check('regenerateDeviceKey → a new PQ fingerprint', rotated && !!before && before !== after);
}

// ===========================================================================
console.log('\n— Fix 10: per-assignment ML-DSA keys —');
{
  const { getAssignmentKey, getAssignmentPqKey, regenerateAssignmentKey, deleteAssignmentKey } = await import('../src/lib/assignmentKeys');
  const { getOrCreatePqKey } = await import('../src/lib/pqKeyStore');
  const device = await getOrCreatePqKey();
  const kA = await getAssignmentKey('Harbor fire');
  const pA = await getAssignmentPqKey('Harbor fire', kA);
  const pA2 = await getAssignmentPqKey('  harbor FIRE ', await getAssignmentKey('  harbor FIRE '));
  const kB = await getAssignmentKey('Council vote');
  const pB = await getAssignmentPqKey('Council vote', kB);
  check('assignment PQ key is software custody', pA.custody === 'software' && pqBlockFor(pA).custody === 'software');
  check('same assignment → same PQ key (lifecycle of the P-256 key)', pA.fingerprint === pA2.fingerprint);
  check('different assignments → different PQ keys', pA.fingerprint !== pB.fingerprint);
  check('assignment PQ key is never the device PQ key', pA.fingerprint !== device.fingerprint && pB.fingerprint !== device.fingerprint);
  const seeds = [...secureMem.entries()].filter(([k]) => k.startsWith('verify_assignment_pq_')).map(([, v]) => JSON.parse(v).seed as string);
  const devSeed = JSON.parse(secureMem.get('verify_pq_seed_v1') ?? '{}').seed;
  check('stored seeds are independent (no shared or device seed)', new Set(seeds).size === seeds.length && !seeds.includes(devSeed));
  const pqSeedA = bytesToHex(base64ToBytes(seeds[0]));
  check('the PQ seed is not derived from the P-256 key bytes', !pqSeedA.includes(kA.privateKeyHex ?? '--') && pqSeedA !== bytesToHex(sha256(hexToBytes(kA.privateKeyHex!))));

  const kA2 = await regenerateAssignmentKey('Harbor fire');
  const pA3 = await getAssignmentPqKey('Harbor fire', kA2);
  check('rotating the assignment key retires its PQ key', pA3.fingerprint !== pA.fingerprint && kA2.fingerprint !== kA.fingerprint);
  // A seed found beside another P-256 key is replaced, never reused.
  const stolen = await getAssignmentPqKey('Harbor fire', kB);
  check('a PQ seed bound to another P-256 key is not reused', stolen.fingerprint !== pA3.fingerprint);
  const councilSlot = 'verify_assignment_pq_' + bytesToHex(sha256(utf8ToBytes('council vote'))).slice(0, 24);
  const hadSeed = secureMem.has(councilSlot);
  await deleteAssignmentKey('Council vote');
  check('deleting the assignment key deletes its PQ seed', hadSeed && !secureMem.has(councilSlot));

  check('selection: assignment capture uses the assignment key', selectCapturePqSigner('Harbor fire', device, pA3) === pA3);
  check('selection: assignment capture without its key is classical-only, never the device key', selectCapturePqSigner('Harbor fire', device, null) === null);
  check('selection: ordinary capture uses the device key', selectCapturePqSigner(null, device, pA3) === device);

  // An assignment-signed record verifies with its own PQ key.
  const rec = freshRecord();
  rec.assignment = { label: 'Harbor fire' };
  rec.pqKey = pqBlockFor(pA3);
  const sig = await pqSignRecordOrDrop(rec, pA3);
  const v = verifyRecordSignature(withPqSignature(await signRecord(rec, devSign), sig));
  check('assignment record carries a verifying PQ layer under the assignment fingerprint', !!v.pq?.signatureValid && rec.pqKey!.fingerprint === pA3.fingerprint);
}

// ===========================================================================
console.log('\n— Fix 11: Merkle tree shape and inclusion —');
{
  for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 13]) {
    const leaves = Array.from({ length: n }, (_, i) => sha256(utf8ToBytes(`leaf${i}`)));
    const root = merkleRoot(leaves);
    let all = true;
    for (let i = 0; i < n; i++) {
      const r = rootFromPath(leaves[i], inclusionPath(leaves, i));
      if (!r || bytesToHex(r) !== bytesToHex(root)) all = false;
      if (n > 1) {
        const wrong = rootFromPath(leaves[(i + 1) % n], inclusionPath(leaves, i));
        if (wrong && bytesToHex(wrong) === bytesToHex(root)) all = false;
      }
    }
    check(`n=${n}: every leaf's path reaches the root, and only that leaf's`, all);
  }
  const l3 = [1, 2, 3].map((i) => sha256(new Uint8Array([i])));
  const dup = [l3[0], l3[1], l3[2], l3[2]];
  check('no duplicated-node ambiguity: [a,b,c] and [a,b,c,c] have different roots (CVE-2012-2459 shape)', bytesToHex(merkleRoot(l3)) !== bytesToHex(merkleRoot(dup)));
  check('a path longer than any tree this app builds is refused', rootFromPath(l3[0], Array.from({ length: 41 }, () => ({ side: 'left' as const, hash: '00'.repeat(32) }))) === null);
  check('a malformed path step is refused', rootFromPath(l3[0], [{ side: 'up' as unknown as 'left', hash: '00'.repeat(32) }]) === null);
}

console.log('\n— Fix 11: leaf vs node, leaf kinds, what the leaf commits to —');
{
  const a = sha256(utf8ToBytes('a'));
  const b = sha256(utf8ToBytes('b'));
  check('a leaf over (left||right) bytes never equals the interior node', bytesToHex(attestationLeafHash(concatBytes(a, b))) !== bytesToHex(nodeHash(a, b)));

  const rec = freshRecord();
  const kp = pqKeyPairFromSeed(randomBytes(32));
  const pq = softwarePqSigner({ ...kp, enrolledAt: 'x' });
  rec.pqKey = pqBlockFor(pq);
  const pqSig = await pqSignRecordOrDrop(rec, pq);
  const signed = withPqSignature(await signRecord(rec, devSign), pqSig);
  const leaf = recordLeafHash(signed)!;
  const content = new TextDecoder().decode(recordLeafContent(signed)!);
  check('the record leaf commits to both signatures', content.includes(signed.signature!) && content.includes(signed.pqSignature!));
  const { pqSignature: _drop, ...stripped } = signed;
  check('stripping the ML-DSA signature changes the leaf', bytesToHex(recordLeafHash(stripped as AttestationRecord)!) !== bytesToHex(leaf));
  const swapped = { ...signed, signature: bytesToBase64(await devSign(sha256(utf8ToBytes('other')))) };
  check('swapping the classical signature changes the leaf', bytesToHex(recordLeafHash(swapped)!) !== bytesToHex(leaf));
  const withOts = { ...signed, ots: { digestHex: '00', submissions: [] }, stereo: null } as AttestationRecord;
  check('post-signing additions (ots, stereo) do not change the leaf (vault copy = embedded copy)', bytesToHex(recordLeafHash(withOts)!) === bytesToHex(leaf));
  check('an unsigned record has no leaf', rec.signature === undefined && recordLeafHash(rec) === null);
  check('record and attestation leaves are separated by tag', bytesToHex(attestationLeafHash(recordLeafContent(signed)!)) !== bytesToHex(leaf));
}

// --- receipts --------------------------------------------------------------
const BTC_TAG = new Uint8Array([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
function varuint(n: number): Uint8Array {
  const out: number[] = [];
  do { let b = n & 0x7f; n = Math.floor(n / 128); if (n > 0) b |= 0x80; out.push(b); } while (n > 0);
  return new Uint8Array(out);
}
/** Bare continuation: append(salt) → sha256 → bitcoin attestation at `height`. */
function btcContinuation(salt: Uint8Array, height: number): Uint8Array {
  const payload = varuint(height);
  return concatBytes(new Uint8Array([0xf0]), varuint(salt.length), salt, new Uint8Array([0x08, 0x00]), BTC_TAG, varuint(payload.length), payload);
}
function header80(merkleRoot32: Uint8Array): Uint8Array {
  const h = new Uint8Array(80);
  h.set(merkleRoot32, 36);
  return h;
}

console.log('\n— Fix 11: verifier — record + path + receipt, and substitution —');
{
  const records: AttestationRecord[] = [];
  for (let i = 0; i < 5; i++) {
    const r = freshRecord();
    const pq = softwarePqSigner({ ...pqKeyPairFromSeed(randomBytes(32)), enrolledAt: 'x' });
    r.pqKey = pqBlockFor(pq);
    const s = await pqSignRecordOrDrop(r, pq);
    records.push(withPqSignature(await signRecord(r, devSign), s));
  }
  const leaves = records.map((r) => recordLeafHash(r)!);
  const root = merkleRoot(leaves);
  const digest = anchorDigest(root, leaves.length);
  const salt = randomBytes(8);
  const confirmedReceipt = wrapBareTimestamp(digest, btcContinuation(salt, 870_000));
  const blockRoot = sha256(concatBytes(digest, salt));
  const headers = new Map([[870_000, header80(blockRoot)]]);
  const proofFor = (i: number, receipts: { receipt: string; state: 'pending' | 'confirmed' }[]): ArchiveInclusionProof => ({
    format: ARCHIVE_ANCHOR_FORMAT, leafKind: 'record', leafIndex: i, treeSize: leaves.length,
    path: inclusionPath(leaves, i), root: bytesToHex(root), builtAt: 'x',
    receipts: receipts.map((r) => ({ calendar: 'https://cal', submittedAt: 'x', ...r })),
  });
  const good = proofFor(2, [{ receipt: bytesToBase64(confirmedReceipt), state: 'confirmed' }]);
  const v = verifyRecordArchiveAnchor(records[2], good, headers);
  check('record + path + Bitcoin receipt + header → confirmed, block binding checked', v.state === 'confirmed' && v.blockBindingChecked && v.blockHeight === 870_000, JSON.stringify(v));
  const vNoHeader = verifyRecordArchiveAnchor(records[2], good);
  check('without a header: confirmed, binding stated unchecked', vNoHeader.state === 'confirmed' && !vNoHeader.blockBindingChecked);
  const badHeader = verifyRecordArchiveAnchor(records[2], good, new Map([[870_000, header80(randomBytes(32))]]));
  check('a header whose Merkle root differs → not confirmed', badHeader.state === 'invalid');
  check('another record with this path → refused', verifyRecordArchiveAnchor(records[3], good).state === 'invalid');
  const { pqSignature: _x, ...noPq } = records[2];
  check('the same record with its ML-DSA signature stripped → refused', verifyRecordArchiveAnchor(noPq as AttestationRecord, good).state === 'invalid');
  const pending = proofFor(2, [{ receipt: bytesToBase64(buildPendingReceipt(digest, 'https://cal')), state: 'pending' }]);
  check('a pending calendar receipt → pending, never confirmed', verifyRecordArchiveAnchor(records[2], pending).state === 'pending');
  // Substitutions.
  const otherDigest = sha256(utf8ToBytes('another tree'));
  const forOther = proofFor(2, [{ receipt: bytesToBase64(buildPendingReceipt(otherDigest, 'https://cal')), state: 'pending' }]);
  check('a receipt for another digest → refused', verifyRecordArchiveAnchor(records[2], forOther).state === 'invalid');
  const forBareRoot = proofFor(2, [{ receipt: bytesToBase64(buildPendingReceipt(root, 'https://cal')), state: 'pending' }]);
  check('a receipt over the bare root (no domain, no size) → refused', verifyRecordArchiveAnchor(records[2], forBareRoot).state === 'invalid');
  const wrongSize = { ...good, treeSize: 6 };
  check('a proof that misstates the tree size → refused', verifyRecordArchiveAnchor(records[2], wrongSize).state === 'invalid');
  const statedRootLie = { ...good, root: '11'.repeat(32) };
  check('a stated root that the path does not reach → refused', verifyRecordArchiveAnchor(records[2], statedRootLie).state === 'invalid');
  check('a record proof is not accepted as an attestation proof', verifyAttestationArchiveAnchor(new Uint8Array([1, 2, 3]), good).state === 'invalid');
  // Interior node presented as a "leaf": the verifier recomputes the leaf, so a shortened path cannot be used.
  const shortened = { ...good, path: good.path.slice(1) };
  check('a shortened path (node-as-leaf) does not verify the record', verifyRecordArchiveAnchor(records[2], shortened).state === 'invalid');
}

console.log('\n— Fix 11/17: device anchorer — batches, retries, counts, proofs —');
{
  const store: { archive: StoredArchive | null; locked: boolean } = { archive: null, locked: false };
  const records = new Map<string, AttestationRecord>();
  async function addRecord(id: string): Promise<void> {
    const r = freshRecord();
    const pq = softwarePqSigner({ ...pqKeyPairFromSeed(randomBytes(32)), enrolledAt: 'x' });
    r.pqKey = pqBlockFor(pq);
    const s = await pqSignRecordOrDrop(r, pq);
    records.set(id, withPqSignature(await signRecord(r, devSign), s));
  }
  for (const id of ['r1', 'r2', 'r3']) await addRecord(id);
  const attestation = bytesToBase64(utf8ToBytes('fake attestation object (CBOR in the app)'));
  let online = true;
  let enabled = true;
  const submitted: string[] = [];
  const confirmAt = new Map<string, number>(); // commitment hex → height
  const salt = randomBytes(8);
  const anchorer = createArchiveAnchorer({
    load: async () => (store.locked ? 'locked' : store.archive ? JSON.parse(JSON.stringify(store.archive)) : null),
    save: async (a) => { store.archive = JSON.parse(JSON.stringify(a)); },
    listRecordIds: async () => [...records.keys()],
    getRecord: async (id) => records.get(id) ?? null,
    attestation: async () => attestation,
    submit: async (digest) => {
      if (!online) return [];
      submitted.push(bytesToHex(digest));
      return [{ calendar: 'https://cal', receipt: buildPendingReceipt(digest, 'https://cal') }];
    },
    fetchUpgrade: async (commitment) => (confirmAt.has(commitment) ? btcContinuation(salt, confirmAt.get(commitment)!) : null),
    enabled: () => enabled,
    now: () => new Date().toISOString(),
  });

  check('before any pass: 3 captures not yet anchored', archiveAnchorLine((await anchorer.counts())!) === '3 captures not yet anchored');
  const p1 = await anchorer.runPass();
  check('first pass anchors all 3 records in one tree', p1?.newBatch === 3 && store.archive?.batches.length === 1 && submitted.length === 1);
  check('… with the App Attest attestation object as a leaf of that tree', store.archive!.batches[0].leaves.some((l) => l.kind === 'app-attest'));
  const c1 = (await anchorer.counts())!;
  check('submitted but unconfirmed still counts as not yet anchored', c1.pending === 3 && c1.anchored === 0 && archiveAnchorLine(c1) === '3 captures not yet anchored');
  const pr2 = (await anchorer.proofForRecord('r2'))!;
  check('proof for r2 verifies as pending', verifyRecordArchiveAnchor(records.get('r2')!, pr2).state === 'pending');

  // Confirmation lands.
  confirmAt.set(store.archive!.batches[0].digestHex, 871_000);
  const p2 = await anchorer.runPass();
  check('the next pass upgrades the receipt to Bitcoin-confirmed', p2?.confirmed === 1 && store.archive!.batches[0].submissions[0].state === 'confirmed');
  check('Settings: all captures anchored', archiveAnchorLine((await anchorer.counts())!) === 'All 3 captures anchored');
  const pr2b = (await anchorer.proofForRecord('r2'))!;
  const digest0 = hexToBytes(store.archive!.batches[0].digestHex);
  const hdr = new Map([[871_000, header80(sha256(concatBytes(digest0, salt)))]]);
  const vr = verifyRecordArchiveAnchor(records.get('r2')!, pr2b, hdr);
  check('the exported proof verifies offline: record + path + receipt + header', vr.state === 'confirmed' && vr.blockBindingChecked);
  const pa = (await anchorer.proofForAttestation(attestation))!;
  check('App Attest attestation proof verifies (its age is provable)', verifyAttestationArchiveAnchor(attestation, pa, hdr).state === 'confirmed');
  check('another attestation object does not verify under that proof', verifyAttestationArchiveAnchor(bytesToBase64(utf8ToBytes('other')), pa).state === 'invalid');

  // Offline at the next batch: kept and retried.
  await addRecord('r4');
  online = false;
  await anchorer.runPass();
  const c2 = (await anchorer.counts())!;
  check('offline: the new capture is batched but counted not submitted', store.archive!.batches.length === 2 && store.archive!.batches[1].submissions.length === 0 && c2.notSubmitted === 1);
  check('Settings: 1 capture not yet anchored', archiveAnchorLine(c2) === '1 capture not yet anchored');
  check('the attestation is not re-anchored in every tree', !store.archive!.batches[1].leaves.some((l) => l.kind === 'app-attest'));
  online = true;
  await anchorer.runPass();
  check('back online: the waiting tree is submitted', store.archive!.batches[1].submissions.length === 1 && submitted.length === 2);
  check('no capture is batched twice', store.archive!.batches.flatMap((b) => b.leaves.filter((l) => l.kind === 'record').map((l) => l.ref)).length === 4);

  // A record changed after anchoring gets no proof (the anchor would be for something else).
  const r3 = records.get('r3')!;
  records.set('r3', { ...r3, pqSignature: undefined });
  check('a record that no longer matches its leaf gets no proof', (await anchorer.proofForRecord('r3')) === null);
  records.set('r3', r3);

  // Locked vault and disabled ledger: no writes, no network.
  store.locked = true;
  const n = submitted.length;
  check('locked vault: the pass does nothing', (await anchorer.runPass()) === null && submitted.length === n);
  check('locked vault: no count is shown rather than a wrong one', (await anchorer.counts()) === null);
  store.locked = false;
  enabled = false;
  await addRecord('r5');
  check('timestamping off: no pass, no network', (await anchorer.runPass()) === null && submitted.length === n);
  check('… the count still tells the truth', archiveAnchorLine((await anchorer.counts())!) === '2 captures not yet anchored');
  check('no captures → no line', archiveAnchorLine({ captures: 0, anchored: 0, pending: 0, notSubmitted: 0 }) === null);
  check('one capture, anchored', archiveAnchorLine({ captures: 1, anchored: 1, pending: 0, notSubmitted: 0 }) === 'Your capture is anchored');
}

// ===========================================================================
console.log('\n— custody wiring in the capture and claim paths —');
{
  const attestSrc = fs.readFileSync(new URL('../src/provenance/attest.ts', import.meta.url), 'utf8');
  check('attest.ts commits the signer custody (no pqPublicBlock without custody)', !/pqPublicBlock\(/.test(attestSrc) && (attestSrc.match(/pqBlockFor\(params\.pq\)/g) ?? []).length === 4);
  const c2paSrc = fs.readFileSync(new URL('../archive/handrolled-verifier/c2pa.ts', import.meta.url), 'utf8');
  check('claim-layer check repeats the committed custody', /custody: block\?\.custody \?\? PQ_CUSTODY/.test(c2paSrc) && !/custody: PQ_CUSTODY \}/.test(c2paSrc));
  const sqSrc = fs.readFileSync(new URL('../src/provenance/sealQueue.ts', import.meta.url), 'utf8');
  check('seal queue no longer skips PQ for assignments', !/assignmentLabel \? null : await getOrCreatePqKey\(\)\.catch\(\(\) => null\);/.test(sqSrc) && /getAssignmentPqKey\(assignmentLabel, key\)/.test(sqSrc));
  const swift = fs.readFileSync(new URL('../modules/secure-enclave/ios/PqEnclaveKey.swift', import.meta.url), 'utf8');
  check('Swift pins the record context literal to pq.ts', swift.includes(`Data("${PQ_CONTEXT_LABEL}".utf8)`) && /guard context == layerContext/.test(swift));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
