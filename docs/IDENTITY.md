<!-- Source Kit 0.1.0 — who a capture says made it, and who vouches for that -->
# Identity — who a capture says made it

A record carries a name only when the device holds a credential that name
came from. Nothing typed into the app reaches a capture, so a name in a
record is always something a verifier can go and check.

Three modes, chosen per capture on the viewfinder pill; Settings holds the
on/off switch.

## Anonymous

The identity reads `redacted`. The signature still chains to the device's
own key, so the capture is still bound to one device; the record just says
nothing about a person.

## Personal

Either of two credentials, whichever is installed. They are different
claims and the app never presents one as the other. Both certificate routes,
a person's and an organization's, live on one screen, because the request
comes first either way and nothing can be imported before the phone has
produced one.

**A personal certificate.** The device builds a PKCS#10 request and signs it
with the Secure Enclave key. A certificate authority checks the person and
issues a certificate for that public key. The C2PA `x5chain` then names a
person a third party has actually verified.

The certificate belongs to the person, not to this app: it is issued against
their own subscription, and any tool that writes CAWG identity assertions can
use it. The key cannot move, because a Secure Enclave key is not exportable,
so a second device needs its own certificate for its own key.

**A website credential** — `sourcekit-site/2` (reads `/1`), for a person who wants a name
on their work without a certificate authority. They publish one static file
on a domain they control:

```
https://<domain>/.well-known/sourcekit-site.json
```

listing the signing keys that domain claims. TLS vouches for the domain.
Nothing in the file is signed, so a verifier that finds a capture's key
listed there learns that whoever controls the domain published that key, and
nothing more. That ceiling is why it is a separate type in the code from an
organization credential.

`/2` adds three optional fields per member; a `/1` file is a `/2` file
without them, and this build still reads it:

```json
{
  "fingerprint": "<sha256 hex of the P-256 public key>",
  "label": "Jane's iPhone",
  "publicKey": "<base64 uncompressed P-256 point>",
  "pqFingerprint": "<sha256 hex of the device's ML-DSA-65 public key>",
  "since": "2026-01-01T00:00:00Z",
  "until": "2026-12-31T00:00:00Z"
}
```

- `pqFingerprint` makes the post-quantum layer mandatory for this signer.
  A capture from the listed P-256 key whose PQ signature is missing, broken,
  or made with another PQ key then reads as evidence on the seal row. The
  app writes this field for the current device when it generates the file.
  Publishing it also covers this key's older captures inside the window, so
  set `since` to when the device started signing post-quantum if earlier
  captures without the layer should keep their standing.
- `since` / `until` set the window during which the site vouches for the key.
  To retire a lost phone, set `until` rather than deleting the line. Captures
  from before the loss keep "Domain verified" and later ones lose it. The
  window is checked against the best capture time the file has: a pinned
  timestamp authority if there is one, otherwise the phone's own clock. Someone
  holding the phone controls that clock, so `until` limits honest captures
  but cannot limit a forger.

"Domain verified" appears only on the device that holds the credential. That
device checks the site file when the user connects or tests the domain, and
the row shows when that last happened ("last checked …"). The site can change
its file later, so the date is part of the claim.

## Organization

The organization's own CA issues a certificate for the device's public key.
Every signature's `x5chain` is then `[org-issued device cert, org CA cert]`,
and the record carries no personal name. Revocation is standard and
verifier-side: the CA publishes OCSP and CRL endpoints in the certificates it
issues, and the app surfaces each certificate's expiry so a desk can ask
whether it is still good.

**Key types.** The device leaf must bind a P-256 key, because that is the
Secure Enclave key that signs. The CA can use any key the verifier handles:
P-256, P-384, or RSA with a 2048-bit or larger modulus. P-384 or RSA-3072 is
recommended for a CA meant to outlive the devices it certifies. The larger
key gives more classical margin over a long lifetime, and a CA on a different
curve does not share a P-256-specific failure. Neither one is
quantum-resistant. A machine that can break P-256 can break both.

**Binding the device's post-quantum key.** An org CA can name the device's
ML-DSA-65 key in the leaf, in this private-use, **non-critical** extension
(src/lib/pq.ts `OID_SOURCEKIT_PQ_KEY`):

```
OID  2.25.126422251691017987279200907608287125264
     (UUID arc, ITU-T X.667; uuid 5f1c0a3e-8b7d-4c2a-9e61-3d4b2a7c9f10)

SourceKitPqKey ::= SEQUENCE {
  algorithm    UTF8String,     -- "ML-DSA-65"
  fingerprint  OCTET STRING    -- SHA-256 of the ML-DSA public key, 32 bytes
}
```

With openssl, in the extension file passed to `openssl x509 -req -extfile`:
`2.25.126422251691017987279200907608287125264=DER:<hex of SourceKitPqKey>`
(`encodePqKeyExtensionValue` builds the hex). The extension has to be
non-critical so that tools that don't know it still accept the certificate.
When the chain holds and the leaf carries the extension, a missing, broken or
different PQ signature is treated as evidence, exactly as with a
`sourcekit-site/2` listing. The binding is only as strong as the CA's own
classical signature. It can expose someone who forges a file without the PQ
key. It cannot stop someone who can also forge the CA.

**What the record's `orgCredential` is.** The capture copies the issuer,
subject and serial of its certificate into the signed record so they can be
displayed. The signer writes that copy, so it proves nothing on its own.
Readers judge identity from the `x5chain` the signature was checked against:

- *Verified*: the chain has more than one link, every link verifies, and it
  reaches an anchor on the C2PA trust list.
- *Certificate*: the links verify but no anchor is reached. The issuer is
  named and marked as not on a list.
- *Credential mismatch* (amber): the record's copy names a different issuer,
  subject or serial from the certificate that signed the file. A genuine
  capture copies these fields from its own certificate, so a disagreement
  means the record's claim is contradicted.
- *Key mismatch* (amber): the record inside was signed by a different key
  from the one that signed the manifest, so it was carried in from another
  file.

## What is recognized, and by whom

Recognition follows the CAWG interim trust model in force until 31 March
2027. A certificate is called **Trusted** only when its chain verifies and
reaches an anchor list the device holds. Only the IPTC Origin Verified News
Publishers List is fetched. The Mozilla S/MIME roots are not: the list is
large, not published as one file, and iOS carries an equivalent store this
module does not query. A certificate with the document-signing purpose and no
such anchor reads **Purpose recognized**, "Recognized purpose; issuer not
checked on this device". CAWG accepts that purpose without naming anchors for
it, but accepting a purpose does not check the issuer. Anyone can mint a
certificate with that purpose under a CA named after anybody. Any other
certificate reads as self-asserted.

Anchors are pinned by SHA-256 over the certificate DER. The identity lists
ship empty and are fetched when the certificate screen or an import opens, at
most weekly and never at launch, so until then every issuer reads as
Certificate rather than Verified. A fetched list that adds anchors is held for
24 hours and used only if the same file is still served then; the list's
SHA-256 is shown on the certificate screen. Other signers' certificates,
in files this app did not seal, are checked against a second list pinned at
build: the C2PA trust list and the anchors the Content Credentials verifier
carries. Either way it is the honest report of what this device can check,
not a verdict on the certificate: a recipient's tool may hold lists this one
does not.

## The post-quantum layer, as a reader sees it

Ordinary captures carry an ML-DSA-65 signature beside the P-256 one. The PQ
key is committed inside the signed payload, so the layer cannot be removed
without leaving a trace. The verifier classifies it once (`pqStatus` on the
report), and the seal row shows the result **next to** the classical answer.
It never changes that answer. If a PQ failure could turn a file red, anyone
able to edit bytes outside the classical signature could discredit a genuine
file.

- Stripped or invalid: "Altered after signing — post-quantum layer: …" in
  amber, and a *PQ altered* stamp beside *Sealed*.
- Missing where expected: "Classical signature only", neutral. A record from
  0.10.0 or later normally carries the layer, but a capture made while its
  PQ key was unavailable seals without one, so absence alone accuses no one.
  De-identified copies and assignment-key captures leave the layer out by
  design and get no PQ sentence.
- Missing, broken or different where a credential lists the PQ key (a
  `sourcekit-site/2` `pqFingerprint`, or the certificate extension above):
  tamper evidence. A different but valid PQ key reads as a disagreement with
  the listing, not as an alteration, because a key change the listing has
  not caught up with looks identical.

## What none of this proves

- A credential says who signed, never what happened in front of the lens.
- A private key that is offered as a credential is a liability. The app
  accepts certificates only, never keys.
- A credential that no longer matches the active signing key is ignored and
  flagged, never quietly used.
