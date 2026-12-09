<!-- Source Kit 0.1.0 — every network call the app can make -->
# Network calls

Every network call the app can make, what triggers it, what leaves the
device, and what happens offline. The rule: **capture, sign, verify, and
export all work with the network off** — and `tests/test-offline.mts`
proves it, with a fetch stub that rejects every call and a tripwire that
fails if verification ever performs even one.

| # | Call | Trigger | What leaves the device | Offline behavior |
|---|------|---------|------------------------|------------------|
| 1 | `GET <registry>/challenge` | Only when an organization registry URL has been entered on the Device key card. Attestation itself runs on first launch with a local challenge and makes no call | Nothing. Receives a 32-byte random challenge | Attestation simply doesn't happen; capture and signing are unaffected |
| 2 | `POST <registry>/attest` | Same flow, once per attestation | The Apple attestation object + the signing public key. No media, no identity, no location | Same as above |
| 3 | RFC 3161 `POST <TSA>` | Sealing a capture (background queue), once per timestamp authority | A SHA-256 digest of the signature — **never the media, never the record** | The seal completes with device-clock time and the record says "device clock only". Queued countersigning does not backdate it |
| 4 | OTS calendar `POST <calendar>/digest` | Sealing a capture, when "Bitcoin-anchored timestamps" is on (default) | A 32-byte SHA-256 digest of the record's signed payload — same disclosure profile as (3) | Queued on-device and submitted on reconnect; the queue delay is recorded in the record (`queueDelayMs`), never backdated |
| 5 | OTS calendar `GET <calendar>/timestamp/<digest>` | Viewing a capture whose anchor is still pending; app start after offline captures | Nothing. Receives the upgraded receipt | The record keeps saying "awaiting confirmation" — no timer-based pretending |
| 5a | OTS calendar `POST <calendar>/digest` and `GET <calendar>/timestamp/<commitment>` for **archive trees** (`src/lib/archiveAnchorStore.ts`) | About a minute after launch, and a jittered 3–8 minutes after a capture seals; only when "Bitcoin-anchored timestamps" is on | One 32-byte digest per tree: a domain-separated hash of the Merkle root over full records (signed payload plus both signatures) and the App Attest attestation object. One digest covers a burst of captures, so it does not track the shutter | The tree waits on-device and is resubmitted at the next pass; pending receipts are re-asked each pass until Bitcoin confirms them. Settings counts the captures not yet anchored |
| 6 | Esplora `GET /block-height/<h>` + `GET /block/<hash>/header`, to **two** independent explorers (mempool.space and blockstream.info) | **A tap only**: "Check the blocks" on the Bitcoin blocks card of Inspect or of an exhibit (`app/asset/[id].tsx`), for a file with a confirmed OTS anchor or a beacon. Opening a file or an exhibit sends nothing. The anchor height is the one in the receipt's own Bitcoin attestation, not the unsigned copy beside it. | The block heights of the anchor and the beacon, which date the capture to within about ten minutes, plus the reader's IP, to both explorers. The button says so before the tap. Receives a block hash from each and an 80-byte header | Nothing is fetched until the tap; the binding and the beacon read "not checked". A header is used only when both explorers name the same hash and the header hashes to it and carries its proof of work (with a per-height difficulty floor); otherwise the result stays unchecked, never verified |
| 7 | Esplora `GET /api/blocks/tip/height`, then `GET /api/block-height/<tip − 1>` (0.10.0 beacon) | A jittered timer decoupled from shutter events, and app foreground — **never a per-capture fetch**, so an observer cannot correlate this traffic with captures. Endpoint pinnable in Settings | Nothing. Receives the tip height, then the hash of the block one below the tip. The beacon records that block (one confirmation), so a one-block reorganization does not leave records naming a block the chain dropped, and the hash and height come from one consistent answer instead of two racing requests | The beacon is simply absent from new records, and the record's `observedAt` staleness is disclosed |
| 8 | Open-Meteo `GET archive-api.open-meteo.com/v1/archive` | **Tapping "Check the archive"** on the Weather card of a located capture, on the asset and Inspect screens — never on open, never part of sealing | **The sealed latitude and longitude, rounded to four decimals, and the capture date.** This is the only call that sends anything about where you were; every other row sends a digest or nothing | The card states "Network not available" rather than inventing a reading |
| 9 | `GET https://<your domain>/.well-known/sourcekit-site.json` | Tapping Create file or Test on Settings › Website, for a domain you typed | Nothing but the request itself, to a domain you entered. No capture, no identity, no location | The screen says the website did not answer. Nothing is stored |
| 10 | `GET https://<org domain>/.well-known/sourcekit-org.json` | Tapping Fetch credential on Settings › Identity via certificate authority | Same as (8) | Same as (8). The file-import path needs no network at all |
| 11 | `GET https://trust.iptc.org/anchor-list.pem` | Opening Settings › Identity via certificate authority, and importing a certificate — at most once a week (plus once more a day after a list held back, below), and never at launch | Nothing. A plain GET for a public file, byte-identical from every device. Receives the anchor list | The device keeps whatever list it already holds, or none, and says which. A certificate it cannot place reads self-asserted rather than untrusted. What arrives is checked before use: at most 2 MB and 1,000 certificates, every block a single DER certificate, and its SHA-256 recorded and shown. A list that **adds** anchors to one already held is not used until the same file is still being served a day later (a release may name known-good hashes, adopted at once); a list that only removes anchors is used at once. TLS authenticates the server; the hold covers a brief interception or a bad push, not a publisher compromised for days |

Calls 3–5 and 7 are hash-or-nothing flows: digests out, receipts in; the
defaults are free, accountless public goods. Call 6 is the exception: a block
height is a coarse timestamp of the capture, so it is sent only when the
reader taps, as with the weather lookup. Calls 9–11 send nothing at all: they are
fetches of public documents, two of them to addresses you typed yourself and
the third to one published list. None of the three is ever triggered by a
capture.

> **Row 8.** Comparing a sealed capture against the
> official weather for that hour is a genuinely useful check, and it costs a
> third party the coordinates. So it does not happen on its own: the card sits
> idle behind a button that names what the tap sends, and nothing leaves until
> someone presses it. Turn location off at the shutter and there is nothing to
> send at all.
>
> Nothing else on either screen resolves a coordinate. Place names are not
> looked up — the platform geocoder would hand the coordinates to Apple — so
> the sealed latitude and longitude are shown as sealed.
>
> **Rows 9 and 10.** Row 8 is the only call that sends a location. Rows 9
> and 10 send no capture data at all, but a request is itself a disclosure:
> the server learns your address and that you are enrolling with it. Each
> fires only when you type a domain and ask for it.

## What there isn't

- No analytics, no telemetry, no crash reporting, no ads.
- **No launch-time phone-home of any kind.** Attestation runs locally. The
  app ships with no registry address and contacts one only after a URL is
  entered.
- No account system, no push tokens, no device fingerprinting.
- No bundled API keys and no bundled server endpoints. The remaining defaults
  (TSA URLs, OTS calendars, the Esplora base) are free public protocols.
- No flow sends capture bytes off the device.

## The capture module makes no calls at all

`modules/exhibit-camera` — the capture session, raw audio master, and sensor
log — performs no network I/O. It opens no socket, makes no request, and has
no endpoint to configure. Capture and the `com.verify.streamedChunks` commitment
are computed entirely on-device, the latter in TypeScript
(`src/provenance/trackChunks.ts`) by demuxing what the module wrote.

`com.verify.streamedChunks` is a project-specific label rather than a `c2pa.*` one,
and rides as a field inside the signed record's capture-metadata block. See
[INTEGRITY.md](INTEGRITY.md) for what that commitment does and doesn't bound.

## Verifying this document

```sh
grep -rn "fetch\|XMLHttpRequest\|WebSocket" src/ app/ modules/
```

Every call site maps to a row above. Grep the bare word rather than `fetch(`:
two surfaces reach the network through an injectable wrapper defaulting to the
global fetch (`otsClient.fetchFn` and `beacon.fetchImpl`), and a paren-grep
misses both.

A call site that doesn't map to a row is a bug. Please report it.
