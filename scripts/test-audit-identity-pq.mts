// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Identity + post-quantum audit regressions. Run: npx tsx scripts/test-audit-identity-pq.mts
 *
 * Every file here is signed through the real builder (buildC2paSegment) and
 * read back through the live verifier (verifyPhotoBytes), then through the
 * same derive functions Inspect and the exhibit screen call. Certificate
 * chains are issued by openssl at run time (a P-384 CA over a P-256 device
 * leaf), so the chain verifier, not a stub, decides what holds.
 *
 *   Fix 0   a record's orgCredential mirror is never the proof: a forged
 *           "Associated Press Issuing CA" over a self-signed device cert is
 *           NOT Verified; over a real chain that says otherwise it is a
 *           Credential mismatch; a real chain reads as its certificate
 *   Fix 1/2 the PQ layer reaches the reader: stripped / invalid → tamper
 *           evidence on the seal row (amber, classical answer unchanged);
 *           no layer where one is expected → "Classical signature only"
 *   Fix 4   sourcekit-site/2 parse; a listed PQ fingerprint makes absence
 *           evidence; a CA-bound PQ fingerprint (pq.ts extension) likewise
 *   Fix 6   a beacon is a claim until beaconState says 'checked'
 *   Fix 13  (personalCert) covered by type + screen; see the report
 */
import * as fs from 'fs';
import * as os from 'os';
import Module from 'node:module';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { encode as jpegEncode } from 'jpeg-js';
import { p256 } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { buildC2paSegment } from '../archive/handrolled-verifier/c2pa';
import { verifyPhotoBytes, pqStatusFor } from '../archive/handrolled-verifier/verifyAsset';
import { buildSelfSignedCert, buildCsr, csrToPem } from '../src/lib/cert';
import { buildRecord, type AttestationRecord } from '../src/provenance/manifest';
import { signRecord, sha256Hex } from '../src/lib/sign';
import {
  generatePqKeyPair, pqPublicBlock, pqPublicBlockFrom, pqFingerprint, encodePqKeyExtensionValue,
  pqFingerprintFromCertExtensions, OID_SOURCEKIT_PQ_KEY, compareAppVersion,
} from '../src/lib/pq';
import { parseCertificate, verifyChain } from '../src/lib/x509';
import { bytesToBase64, bytesToHex, base64ToBytes, concatBytes } from '../src/lib/bytes';
import {
  deriveSeal, deriveSignerIdentity, deriveLabel, deriveTime, derivePlace, deriveStrip, derivePqSeal, siteAnchorFor,
  type ReportView,
} from '../src/components/detail/derive';

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail = ''): void {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failures.push(name); console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`); }
}

// --- fixtures -------------------------------------------------------------

const clean = (() => {
  const w = 64, h = 48;
  const data = Buffer.alloc(w * h * 4);
  for (let i = 0; i < w * h; i++) { data[i * 4] = i & 0xff; data[i * 4 + 1] = (i >> 3) & 0xff; data[i * 4 + 2] = 90; data[i * 4 + 3] = 255; }
  return new Uint8Array(jpegEncode({ data, width: w, height: h }, 80).data);
})();

const devPriv = p256.utils.randomPrivateKey();
const devPub = p256.getPublicKey(devPriv, false);
const devFp = bytesToHex(sha256(devPub));
const devSign = async (d: Uint8Array) => p256.sign(d, devPriv, { lowS: true }).toDERRawBytes();
const selfCert = await buildSelfSignedCert(devPub, devSign, new Date(Date.now() - 60_000));
const pqKeys = generatePqKeyPair();
const pqFp = pqFingerprint(pqKeys.publicKey);

/** openssl-issued chain: P-384 CA "Test Newsroom", P-256 device leaf for devPub. */
function issueChain(subject: { cn: string; org?: string }, pqFingerprintHex: string | null, eku: string | null = null, caAlg: 'p384' | 'rsa3072' = 'p384'): Promise<{ leaf: Uint8Array; ca: Uint8Array }> {
  return (async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sk-idpq-'));
    const run = (args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
    if (caAlg === 'rsa3072') run(['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', 'ca.key']);
    else run(['ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'ca.key']);
    run(['req', '-x509', '-new', '-key', 'ca.key', '-sha384', '-days', '30', '-subj', '/O=Test Newsroom/CN=Test Newsroom Issuing CA',
      '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', 'ca.pem']);
    const csr = await buildCsr(devPub, devSign, { commonName: subject.cn, organization: subject.org ?? null });
    fs.writeFileSync(path.join(dir, 'dev.csr'), csrToPem(csr));
    const ext = ['basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature'];
    if (eku) ext.push(`extendedKeyUsage=${eku}`);
    if (pqFingerprintHex) ext.push(`${OID_SOURCEKIT_PQ_KEY}=DER:${bytesToHex(encodePqKeyExtensionValue(pqFingerprintHex))}`);
    fs.writeFileSync(path.join(dir, 'ext.cnf'), ext.join('\n') + '\n');
    run(['x509', '-req', '-in', 'dev.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '10', '-sha384',
      '-extfile', 'ext.cnf', '-outform', 'DER', '-out', 'leaf.der']);
    run(['x509', '-in', 'ca.pem', '-outform', 'DER', '-out', 'ca.der']);
    const out = { leaf: new Uint8Array(fs.readFileSync(path.join(dir, 'leaf.der'))), ca: new Uint8Array(fs.readFileSync(path.join(dir, 'ca.der'))) };
    fs.rmSync(dir, { recursive: true, force: true });
    return out;
  })();
}

interface RecordOpts {
  identity?: AttestationRecord['identity'];
  orgCredential?: AttestationRecord['orgCredential'];
  appVersion?: string;
  pq?: 'sign' | 'strip' | 'corrupt' | 'none';
  deidentified?: boolean;
  beacon?: { blockHash: string; blockHeight: number; observedAt: string } | null;
}

async function signedJpeg(chain: Uint8Array[], o: RecordOpts = {}): Promise<{ bytes: Uint8Array; record: AttestationRecord }> {
  const rec = buildRecord({
    assetSha256: sha256Hex(clean), assetBytes: clean.length, mime: 'image/jpeg', kind: 'photo',
    capturedAt: new Date().toISOString(), appVersion: o.appVersion ?? '0.26.0', deviceModel: 'iPhone 15 Pro', platform: 'ios',
    identity: o.identity ?? { author: null, organization: null },
    context: { location: 'redacted', headingDeg: null, pressureHPa: null, altitudeM: null, motion: null },
    publicKeyBase64: bytesToBase64(devPub), fingerprint: devFp,
  });
  if (o.orgCredential !== undefined) rec.orgCredential = o.orgCredential;
  if (o.deidentified) (rec as unknown as Record<string, unknown>).deidentified = { at: new Date().toISOString(), removed: ['identity'] };
  if (o.beacon) (rec as unknown as Record<string, unknown>).beacon = o.beacon;
  const pqMode = o.pq ?? 'none';
  if (pqMode !== 'none') {
    rec.pqKey = pqPublicBlock(pqKeys.publicKey, new Date().toISOString());
    // Record-only scope: the claim layer is out by design, so each state
    // below is the record layer's alone.
    rec.pqScope = 'record';
  }
  let signed = await signRecord(rec, devSign, undefined, pqMode === 'none' ? null : { secretKey: pqKeys.secretKey });
  if (pqMode === 'strip') {
    const { pqSignature: _drop, ...rest } = signed;
    signed = rest as AttestationRecord;
  } else if (pqMode === 'corrupt') {
    const sig = base64ToBytes(signed.pqSignature!);
    sig[10] ^= 0x01;
    signed = { ...signed, pqSignature: bytesToBase64(sig) };
  }
  const seg = await buildC2paSegment({
    appName: 'Source Kit/0.26.0', mime: 'image/jpeg', title: 't.jpg',
    instanceId: 'xmp:iid:' + bytesToHex(sha256(new Uint8Array([Math.random() * 255]))).slice(0, 32),
    telemetry: signed as unknown as Record<string, unknown>,
    signDigest: devSign, certChain: chain, cleanFileSha256: sha256(clean),
  }, 2);
  return { bytes: concatBytes(clean.subarray(0, 2), seg, clean.subarray(2)), record: signed };
}

async function read(bytes: Uint8Array) {
  const report = await verifyPhotoBytes(bytes);
  return { report, view: report as unknown as ReportView, record: report.record };
}

function label(record: AttestationRecord | null, view: ReportView, site: ReturnType<typeof siteAnchorFor> = null, beacon: Parameters<typeof deriveTime>[4] = null) {
  const seal = deriveSeal(record, view, null, null, site);
  const time = deriveTime(record, view, null, null, beacon);
  const identity = deriveSignerIdentity(record, site, null, view);
  return { seal, time, identity, label: deriveLabel({ record, foreign: null, seal, time, place: derivePlace(record), identity, edits: null }) };
}
const sealRow = (l: ReturnType<typeof label>) => l.label.rows.find((r) => r.id === 'seal')!;
const whoRow = (l: ReturnType<typeof label>) => l.label.rows.find((r) => r.id === 'who');

// --- Fix 0: the orgCredential mirror --------------------------------------

console.log('\n— Fix 0: a record\'s org-credential mirror is not proof —');
{
  const forged = { issuer: 'Associated Press Issuing CA', subject: 'Associated Press', serialHex: '01', notAfter: '2030-01-01T00:00:00Z' };
  const { bytes } = await signedJpeg([selfCert], { orgCredential: forged });
  const { report, view, record } = await read(bytes);
  check('forged mirror file still verifies classically (the forgery is only a claim)', report.verdict === 'INTACT', report.verdict);
  check('self-signed chain: linksValid is not a two-link chain', (report.c2pa?.certChain?.length ?? 0) === 1);
  const l = label(record, view);
  check('forged AP mirror over a self-signed cert is NOT Verified', l.identity.tag !== 'Verified' && l.identity.tone !== 'established', `${l.identity.tag}`);
  check('… it reads Credential mismatch, attention', l.identity.tag === 'Credential mismatch' && l.identity.tone === 'attention', `${l.identity.tag}/${l.identity.tone}`);
  check('… the who row carries the mismatch word in amber', whoRow(l)?.word === 'Credential mismatch' && whoRow(l)?.tone === 'attention', JSON.stringify(whoRow(l)));
  check('… the seal does not vouch the forged organization', l.seal.signer === null, String(l.seal.signer));
  check('… the strip has no Certified/Verified stamp', !deriveStrip({ seal: l.seal, time: l.time, identity: l.identity, foreign: null, edits: null })!.stamps.some((s) => /Certified|Verified/.test(s.label)));

  // The same forgery against a report that says the chain does NOT hold.
  const brokenView = { ...view, c2pa: { ...view.c2pa!, certChain: { linksValid: false, checked: true, length: 2 } } } as ReportView;
  check('forged mirror with linksValid=false is NOT Verified', deriveSignerIdentity(record, null, null, brokenView).tag !== 'Verified');
}

console.log('\n— Fix 0: real certificate chains (openssl P-384 CA → P-256 device leaf) —');
{
  const orgChain = await issueChain({ cn: 'Jane Doe', org: 'Test Newsroom Staff' }, null);
  const leafInfo = parseCertificate(orgChain.leaf);
  check('x509 accepts a P-384 CA over a P-256 device leaf', verifyChain([orgChain.leaf, orgChain.ca], [], Date.now()).linksValid);
  const serial = bytesToHex(leafInfo.serial[0] === 0 ? leafInfo.serial.subarray(1) : leafInfo.serial);
  const genuineMirror = { issuer: 'Test Newsroom', subject: 'Test Newsroom Staff', serialHex: serial, notAfter: new Date(leafInfo.notAfterMs).toISOString() };

  const g = await read((await signedJpeg([orgChain.leaf, orgChain.ca], { identity: { author: null, organization: 'Test Newsroom Staff' }, orgCredential: genuineMirror })).bytes);
  check('org chain verifies on the live path', g.report.c2pa?.certChain?.linksValid === true && g.report.c2pa?.certChain?.length === 2, JSON.stringify(g.report.c2pa?.certChain));
  check('report carries what the certificate says', g.report.c2pa?.signerCert?.issuerOrg === 'Test Newsroom' && g.report.c2pa?.recordKeyMatchesLeaf === true);
  const gl = label(g.record, g.view);
  check('genuine org chain, no trust-list anchor → Certificate (neutral), not Verified', gl.identity.tag === 'Certificate' && gl.identity.tone === 'neutral', gl.identity.tag);
  check('… naming the issuer from the certificate', (gl.identity.by ?? '').includes('Test Newsroom'), gl.identity.by ?? '');

  const anchoredView = { ...g.view, c2pa: { ...g.view.c2pa!, signerCert: { ...g.view.c2pa!.signerCert!, anchor: { name: 'Example Root' } } } } as ReportView;
  const al = deriveSignerIdentity(g.record, null, null, anchoredView);
  check('genuine chain reaching a trust-list anchor → Verified', al.tag === 'Verified' && al.tone === 'established', al.tag);
  check('… and the seal vouches the certificate\'s issuer', deriveSeal(g.record, anchoredView, null).signer === 'Test Newsroom');

  const lie = { ...genuineMirror, issuer: 'Associated Press Issuing CA' };
  const f = await read((await signedJpeg([orgChain.leaf, orgChain.ca], { identity: { author: null, organization: 'Test Newsroom Staff' }, orgCredential: lie })).bytes);
  const fl = deriveSignerIdentity(f.record, null, null, { ...f.view, c2pa: { ...f.view.c2pa!, signerCert: { ...f.view.c2pa!.signerCert!, anchor: { name: 'Example Root' } } } } as ReportView);
  check('mirror naming another issuer over a real anchored chain → Credential mismatch', fl.tag === 'Credential mismatch' && fl.tone === 'attention', fl.tag);

  // Under-claim: an own-format record whose x5chain is a CA-issued personal
  // certificate (no mirror; the author is the certificate's CN).
  const personal = await read((await signedJpeg([orgChain.leaf, orgChain.ca], { identity: { author: 'Jane Doe', organization: null }, orgCredential: null })).bytes);
  const pl = deriveSignerIdentity(personal.record, null, null, personal.view);
  check('personal chain that holds is not "Unverified · Self reported"', pl.tag !== 'Unverified', pl.tag);
  check('… it reads Certificate, naming the certificate\'s subject', pl.tag === 'Certificate' && pl.name === 'Jane Doe', `${pl.tag} ${pl.name}`);
  const impostor = await read((await signedJpeg([orgChain.leaf, orgChain.ca], { identity: { author: 'Someone Else', organization: null }, orgCredential: null })).bytes);
  check('author that is not the certificate\'s name → Credential mismatch', deriveSignerIdentity(impostor.record, null, null, impostor.view).tag === 'Credential mismatch');
  const selfAuthor = await read((await signedJpeg([selfCert], { identity: { author: 'Jane Doe', organization: null } })).bytes);
  check('self-signed device cert with an author stays self-reported (no false mismatch)', deriveSignerIdentity(selfAuthor.record, null, null, selfAuthor.view).tag === 'Unverified');
}

console.log('\n— key confusion: a record carried into another signer\'s manifest —');
{
  const { record: mine } = await signedJpeg([selfCert], { identity: { author: 'Jane Doe', organization: null } });
  const strangerPriv = p256.utils.randomPrivateKey();
  const strangerSign = async (d: Uint8Array) => p256.sign(d, strangerPriv, { lowS: true }).toDERRawBytes();
  const strangerCert = await buildSelfSignedCert(p256.getPublicKey(strangerPriv, false), strangerSign, new Date(Date.now() - 60_000));
  const seg = await buildC2paSegment({
    appName: 'Source Kit/0.26.0', mime: 'image/jpeg', title: 't.jpg', instanceId: 'xmp:iid:' + 'ab'.repeat(16),
    telemetry: mine as unknown as Record<string, unknown>, signDigest: strangerSign, certChain: [strangerCert], cleanFileSha256: sha256(clean),
  }, 2);
  const r = await read(concatBytes(clean.subarray(0, 2), seg, clean.subarray(2)));
  check('lifted record: report says the record key is not the leaf key', r.report.c2pa?.recordKeyMatchesLeaf === false);
  const site = siteAnchorFor({ domain: 'example.org', fingerprint: devFp, verifiedAt: new Date().toISOString() }, r.record, r.view);
  check('lifted record: this device\'s site credential does not apply', site === null);
  const id = deriveSignerIdentity(r.record, site, null, r.view);
  check('lifted record: identity reads Key mismatch, attention', id.tag === 'Key mismatch' && id.tone === 'attention', id.tag);
  check('lifted record: seal shows the FILE signer\'s key, not the record\'s label', deriveSeal(r.record, r.view, null).keyFingerprint !== devFp);
}

// --- Fix 1/2: PQ layer visible to readers ---------------------------------

console.log('\n— Fix 1/2: post-quantum layer, per state —');
{
  const states: Record<string, Awaited<ReturnType<typeof read>>> = {};
  for (const m of ['sign', 'strip', 'corrupt', 'none'] as const) states[m] = await read((await signedJpeg([selfCert], { pq: m })).bytes);
  const deid = await read((await signedJpeg([selfCert], { deidentified: true, identity: 'redacted' })).bytes);
  const old = await read((await signedJpeg([selfCert], { appVersion: '0.9.4' })).bytes);

  check('pqStatus verified', states.sign.report.pqStatus?.state === 'verified', JSON.stringify(states.sign.report.pqStatus));
  check('pqStatus stripped', states.strip.report.pqStatus?.state === 'stripped', JSON.stringify(states.strip.report.pqStatus));
  check('pqStatus invalid', states.corrupt.report.pqStatus?.state === 'invalid', JSON.stringify(states.corrupt.report.pqStatus));
  check('pqStatus absent + expected on a current-version record', states.none.report.pqStatus?.state === 'absent' && (states.none.report.pqStatus as { expected: boolean }).expected === true);
  check('pqStatus absent, not expected, on a de-identified copy', deid.report.pqStatus?.state === 'absent' && !(deid.report.pqStatus as { expected: boolean }).expected);
  check('pqStatus absent, not expected, before 0.10.0', old.report.pqStatus?.state === 'absent' && !(old.report.pqStatus as { expected: boolean }).expected);
  check('verified status carries the fingerprint of the committed key', states.sign.report.pqStatus?.state === 'verified' && states.sign.report.pqStatus.fingerprint === pqFp);

  // The invariant: no PQ-driven verdict change.
  const verdicts = new Set(Object.values(states).map((s) => s.report.verdict));
  check('classical verdict identical across every PQ state', verdicts.size === 1 && verdicts.has('INTACT'), [...verdicts].join(','));

  const ls = Object.fromEntries(Object.entries(states).map(([k, v]) => [k, label(v.record, v.view)]));
  check('stripped: seal row answer stays "No"', sealRow(ls.strip).answer === 'No');
  check('stripped: seal row is amber "Post-quantum"', sealRow(ls.strip).word === 'Post-quantum' && sealRow(ls.strip).tone === 'attention', JSON.stringify(sealRow(ls.strip)));
  check('stripped: caption says altered after signing — post-quantum layer', sealRow(ls.strip).caption.startsWith('Altered after signing — post-quantum layer'), sealRow(ls.strip).caption);
  check('stripped: strip gains a PQ altered stamp beside Sealed', ls.strip.label.strip!.stamps.some((s) => s.label === 'PQ altered') && ls.strip.label.strip!.stamps.some((s) => s.label === 'Sealed'));
  check('invalid: same tamper evidence', sealRow(ls.corrupt).tone === 'attention' && sealRow(ls.corrupt).caption.includes('does not verify'), sealRow(ls.corrupt).caption);
  check('verified: seal row keeps its classical word', sealRow(ls.sign).word !== 'Post-quantum' && ls.sign.seal.pq?.state === 'verified');
  check('verified: custody named honestly', (ls.sign.seal.pq?.detail ?? '').includes('software key'));
  check('absent where expected: "Classical signature only", neutral', sealRow(ls.none).caption.endsWith('Classical signature only.') && sealRow(ls.none).tone !== 'attention', JSON.stringify(sealRow(ls.none)));
  const ld = label(deid.record, deid.view);
  check('de-identified copy: no PQ sentence at all', ld.seal.pq?.state === 'none' && !sealRow(ld).caption.includes('Classical'));

  // A PQ finding never decorates a file that is already altered.
  const altered = { ...states.strip.view, signatureValid: false } as ReportView;
  const la = label(states.strip.record, altered);
  check('altered file: PQ adds nothing on top of the classical Yes', sealRow(la).answer === 'Yes' && sealRow(la).word !== 'Post-quantum');

  // Tamper outranks: one stripped layer beside one valid one is still stripped.
  const ok = { present: true, keyCommitted: true, keyFingerprintMatches: true, signatureValid: true, custody: 'software' as const };
  const gone = { ...ok, present: false, signatureValid: false };
  check('pqStatusFor: stripped claim beside a valid record → stripped', pqStatusFor(gone, ok, true, states.sign.record).state === 'stripped');
  check('pqStatusFor: missing claim entry with pqScope=record is not tamper', pqStatusFor(gone, ok, false, states.sign.record).state === 'verified');
}

console.log('\n— sign.ts: a PQ block whose fingerprint label lies is not verified —');
{
  const { record } = await signedJpeg([selfCert], { pq: 'sign' });
  // Re-sign a record whose block states a wrong fingerprint label.
  const rec = { ...record, pqKey: { ...record.pqKey!, fingerprint: '00'.repeat(32) } } as AttestationRecord;
  delete (rec as Partial<AttestationRecord>).signature; delete (rec as Partial<AttestationRecord>).pqSignature;
  const resigned = await signRecord(rec, devSign, undefined, { secretKey: pqKeys.secretKey });
  const { verifyRecordSignature } = await import('../src/lib/sign');
  const v = verifyRecordSignature(resigned);
  check('mislabelled block: classical still valid', v.signatureValid);
  check('mislabelled block: PQ layer not counted as verified', v.pq?.signatureValid === false && v.pq?.keyFingerprintMatches === false);
}

// --- Fix 4: identity anchors carry PQ -------------------------------------

console.log('\n— Fix 4: sourcekit-site/2 and the certificate PQ binding —');
{
  const none = await read((await signedJpeg([selfCert], { pq: 'none' })).bytes);
  const signed = await read((await signedJpeg([selfCert], { pq: 'sign' })).bytes);
  const cred = (pq: string | null, extra: Record<string, string> = {}) =>
    ({ domain: 'example.org', fingerprint: devFp, pqFingerprint: pq, verifiedAt: '2026-11-01T00:00:00Z', ...extra });

  const siteNone = siteAnchorFor(cred(pqFp), none.record, none.view);
  check('site anchor matches the signing key', siteNone?.domain === 'example.org');
  const ln = label(none.record, none.view, siteNone);
  check('site lists a PQ key, file has none → tamper evidence', ln.seal.pq?.state === 'tampered' && sealRow(ln).tone === 'attention', JSON.stringify(ln.seal.pq));
  check('… classical answer unchanged', sealRow(ln).answer === 'No' && none.report.verdict === 'INTACT');
  check('site lists the PQ key, file carries it → verified', derivePqSeal(signed.record, signed.view, siteAnchorFor(cred(pqFp), signed.record, signed.view)).state === 'verified');
  check('site lists ANOTHER PQ key → unlisted (amber, not "altered")',
    derivePqSeal(signed.record, signed.view, siteAnchorFor(cred('ab'.repeat(32)), signed.record, signed.view)).state === 'unlisted');
  check('site with no PQ fingerprint: absence stays "classical only"', derivePqSeal(none.record, none.view, siteAnchorFor(cred(null), none.record, none.view)).state === 'classical-only');
  const outside = siteAnchorFor(cred(pqFp, { until: '2000-01-01T00:00:00Z' }), none.record, none.view);
  check('outside the listing window the PQ demand does not apply', derivePqSeal(none.record, none.view, outside).state === 'classical-only');
  check('outside the listing window the domain does not vouch', deriveSignerIdentity(none.record, outside, null, none.view).tag !== 'Domain verified');
  const inside = siteAnchorFor(cred(pqFp), signed.record, signed.view);
  const idIn = deriveSignerIdentity({ ...signed.record!, identity: { author: 'Jane', organization: null } }, inside, null, signed.view);
  check('inside the window: Domain verified, with the last-checked date', idIn.tag === 'Domain verified' && (idIn.by ?? '').includes('last checked'), idIn.by ?? '');

  // Certificate-bound PQ fingerprint (pq.ts OID_SOURCEKIT_PQ_KEY).
  const chain = await issueChain({ cn: 'Jane Doe' }, pqFp);
  check('the PQ extension round-trips through a real certificate', pqFingerprintFromCertExtensions(parseCertificate(chain.leaf).extensions) === pqFp);
  check('a certificate with the (non-critical) extension still chains', verifyChain([chain.leaf, chain.ca], [], Date.now()).linksValid);
  const cNone = await read((await signedJpeg([chain.leaf, chain.ca], { identity: { author: 'Jane Doe', organization: null } })).bytes);
  check('report carries the leaf\'s PQ fingerprint', cNone.report.c2pa?.signerCert?.pqFingerprint === pqFp);
  check('chain binds a PQ key, file has none → tamper evidence', derivePqSeal(cNone.record, cNone.view, null).state === 'tampered');
  const cSigned = await read((await signedJpeg([chain.leaf, chain.ca], { identity: { author: 'Jane Doe', organization: null }, pq: 'sign' })).bytes);
  check('chain binds the PQ key the file carries → verified', derivePqSeal(cSigned.record, cSigned.view, null).state === 'verified');
}

console.log('\n— Fix 6: the beacon is a claim until checked —');
{
  const beacon = { blockHash: '00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054', blockHeight: 800_000, observedAt: new Date().toISOString() };
  const r = await read((await signedJpeg([selfCert], { beacon })).bytes);
  const unchecked = deriveTime(r.record, r.view, null, null, null);
  check('unchecked beacon is not met', !unchecked.checks.some((c) => c.met) && unchecked.ledger === null, JSON.stringify(unchecked.checks));
  check('unchecked beacon is stated as a claim', unchecked.checks.some((c) => c.name === 'Bitcoin beacon' && c.detail.includes('not checked')));
  check('claimed (beacon.ts) reads the same as unchecked', !deriveTime(r.record, r.view, null, null, 'claimed').established);
  const contra = deriveTime(r.record, r.view, null, null, 'contradicted');
  check('contradicted beacon is stated, never met', contra.checks.some((c) => c.name === 'Bitcoin beacon' && !c.met && c.detail.includes('cannot be')));
  const ok = deriveTime(r.record, r.view, null, null, 'checked');
  check('checked beacon is met: Sealed after block N', ok.checks.some((c) => c.met && c.detail.startsWith('Sealed after block 800,000')) && ok.ledger?.beaconHeight === 800_000);
}

// --- modules that import React Native: loaded behind a CJS stub ----------
// siteCredential and personalCert pull expo-secure-store and react-native
// through deviceKey/theme. Their logic under test is pure, so the native
// modules are replaced with an inert stub for this process only.
const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sk-rnstub-'));
const stubPath = path.join(stubDir, 'stub.cjs');
fs.writeFileSync(stubPath, `const mem=new Map();
function any(){ const f=function(){return null}; return new Proxy(f,{get:(t,p)=> p==='then'?undefined: p===Symbol.toPrimitive?()=>'':any(), apply:()=>null, construct:()=>any()}); }
module.exports=new Proxy({ __esModule:true, default:{}, Platform:{OS:'ios',select:(o)=>o.ios}, NativeModules:{},
 requireNativeModule:()=>({}), requireOptionalNativeModule:()=>null, WHEN_UNLOCKED_THIS_DEVICE_ONLY:0,
 getItemAsync:async(k)=>mem.get(k)??null, setItemAsync:async(k,v)=>{mem.set(k,v)}, deleteItemAsync:async(k)=>{mem.delete(k)},
},{get:(t,p)=> p in t ? t[p] : any()});`);
const M = Module as unknown as { _resolveFilename: (r: string, ...a: unknown[]) => string };
const origResolve = M._resolveFilename;
M._resolveFilename = function (this: unknown, req: string, ...rest: unknown[]) {
  if (/^(react-native|expo|@react-native|@expo)/.test(req)) return stubPath;
  return origResolve.call(this, req, ...rest);
};

console.log('\n— Fix 4: sourcekit-site/2 document parsing —');
{
  const { parseSiteDocument, SITE_FORMAT } = await import('../src/lib/siteCredential');
  const member = { fingerprint: devFp, label: 'Jane', publicKey: bytesToBase64(devPub) };
  const doc = (format: string, extra: Record<string, unknown> = {}) => JSON.stringify({ format, organization: 'Example', members: [{ ...member, ...extra }] });
  const throws = (f: () => unknown) => { try { f(); return false; } catch { return true; } };
  check('this build writes sourcekit-site/2', SITE_FORMAT === 'sourcekit-site/2');
  check('/1 still parses', parseSiteDocument(doc('sourcekit-site/1')).members[0].fingerprint === devFp);
  const d2 = parseSiteDocument(doc('sourcekit-site/2', { pqFingerprint: pqFp.toUpperCase(), since: '2026-01-01T00:00:00Z', until: '2027-01-01T00:00:00Z' }));
  check('/2 reads pqFingerprint (normalized) and the window', d2.members[0].pqFingerprint === pqFp && d2.members[0].since === '2026-01-01T00:00:00Z' && !!d2.members[0].until);
  check('/1 carrying /2 fields: the fields are not read', parseSiteDocument(doc('sourcekit-site/1', { pqFingerprint: pqFp })).members[0].pqFingerprint === undefined);
  check('/2 rejects a PQ fingerprint that is not a digest', throws(() => parseSiteDocument(doc('sourcekit-site/2', { pqFingerprint: 'abc' }))));
  check('/2 rejects a window that ends before it begins', throws(() => parseSiteDocument(doc('sourcekit-site/2', { since: '2027-01-01T00:00:00Z', until: '2026-01-01T00:00:00Z' }))));
  check('/2 rejects a date that is not a date', throws(() => parseSiteDocument(doc('sourcekit-site/2', { until: 'next tuesday' }))));
  check('a mislabelled member key is still refused', throws(() => parseSiteDocument(doc('sourcekit-site/2', { fingerprint: '00'.repeat(32) }))));
}

console.log('\n— Fix 13: document-signing purpose is not Trusted on its own —');
{
  const { evaluateIdentityTrust } = await import('../src/lib/personalCert');
  const selfMade = await issueChain({ cn: 'Jane Doe' }, null, '1.3.6.1.5.5.7.3.36');
  const t = await evaluateIdentityTrust(selfMade.leaf, selfMade.ca);
  check('self-made CA + document-signing leaf → purpose-only, not trusted', t.level === 'purpose-only', JSON.stringify(t));
  check('… and says the issuer was not checked', t.level !== 'trusted' && t.reason.startsWith('Recognized purpose; issuer not checked on this device'));
  const email = await issueChain({ cn: 'Jane Doe' }, null, 'emailProtection');
  check('email-protection leaf with no anchor → self-asserted', (await evaluateIdentityTrust(email.leaf, email.ca)).level === 'self-asserted');
}

// --- orgCert: a P-384 org CA is accepted at import -------------------------
console.log('\n— orgCert: CA key types —');
{
  const { parseCertInfo, pqFingerprintFromCert, setOrgCredential } = await import('../src/lib/orgCert');
  const chain = await issueChain({ cn: 'Jane Doe', org: 'Test Newsroom Staff' }, pqFp);
  const rsa = await issueChain({ cn: 'Jane Doe', org: 'Test Newsroom Staff' }, pqFp, null, 'rsa3072');
  check('parseCertInfo refuses an RSA CA (it reads device leaves only)', (() => { try { parseCertInfo(rsa.ca); return false; } catch { return true; } })());
  const rsaCred = await setOrgCredential(rsa.leaf, rsa.ca, devPub).catch((e: Error) => e);
  check('setOrgCredential accepts an RSA-3072 org CA', !(rsaCred instanceof Error), rsaCred instanceof Error ? rsaCred.message : '');
  check('… and records the leaf\'s PQ binding', !(rsaCred instanceof Error) && rsaCred.info.pqFingerprint === pqFp);
  const p384Cred = await setOrgCredential(chain.leaf, chain.ca, devPub).catch((e: Error) => e);
  check('setOrgCredential accepts a P-384 org CA', !(p384Cred instanceof Error));
  check('setOrgCredential still refuses a leaf for another key', (await setOrgCredential(chain.leaf, chain.ca, p256.getPublicKey(p256.utils.randomPrivateKey(), false)).catch(() => 'refused')) === 'refused');
  check('orgCert reads the leaf\'s PQ binding', pqFingerprintFromCert(chain.leaf) === pqFp);
  check('no extension → null', pqFingerprintFromCert(chain.ca) === null);
}

console.log('\n— misc —');
check('compareAppVersion orders and refuses junk', compareAppVersion('0.10.0', '0.9.9') === 1 && compareAppVersion('x', '0.1.0') === null);
check('pqPublicBlockFrom accepts secure-enclave custody', pqPublicBlockFrom({ ...pqPublicBlock(pqKeys.publicKey, '', 'secure-enclave') })?.custody === 'secure-enclave');
check('pqPublicBlockFrom rejects an unknown custody', pqPublicBlockFrom({ ...pqPublicBlock(pqKeys.publicKey, ''), custody: 'hsm' }) === null);
check('encodePqKeyExtensionValue rejects a non-digest', (() => { try { encodePqKeyExtensionValue('zz'); return false; } catch { return true; } })());

console.log(`\n${passed} passed, ${failures.length} failed`);
fs.rmSync(stubDir, { recursive: true, force: true });
if (failures.length) { for (const f of failures) console.log('  - ' + f); process.exit(1); }
