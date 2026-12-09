// Source Kit 0.1.0 — settings: proofs, sinks, vault and diagnostics
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Settings — seven sections, top to bottom:
 *   1. Notice (the beta status, bold and verbatim, + feedback link)
 *   2. Device ID (hardware key, App Attest drill-in, copy/rotate, device line)
 *   3. Signer Information (website, certificate — each behind its own
 *      over TLS from the org's domain, or imported as a file)
 *   4. What gets recorded — one tight line per toggle, in two explicit
 *      groups: "Identifying — sealed into the file" in muted terracotta
 *      (location, identity, Wi-Fi, transcript) and "Evidence —
 *      about the moment, not you" in sage green (multiple lenses, shutter
 *      burst, raw audio, full-rate motion log). The face check keeps a
 *      third color of its own; the Bitcoin-anchored timestamp row closes
 *      the card.
 *   5. Privacy & Security (app lock, camera roll, Bitcoin anchor status,
 *      erase all data)
 *   6. Appearance (Device / Dark / Light — Device follows the iPhone)
 *   7. Diagnostics (the last 30 capture/seal events, errors verbatim, Clear)
 * One line per row, one sub-line max. Deliberately absent: a Bitcoin on/off
 * switch (anchoring is default-always-on; status stays, read-only).
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Constants from 'expo-constants';
import { runSessionSoak, describeSoak, type SoakReport } from '../../src/lib/sessionSoak';
import {
  View,
  Text,
  StyleSheet,
  ScrollView,
  Switch,
  TextInput,
  Alert,
  Pressable,
  Platform,
  Linking,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useFocusEffect, useRouter, useNavigation } from 'expo-router';
import { Ionicons } from '@expo/vector-icons';
import * as LocalAuthentication from 'expo-local-authentication';
import * as Sharing from 'expo-sharing';
import * as Clipboard from 'expo-clipboard';
import * as FileSystem from 'expo-file-system/legacy';
import * as Device from 'expo-device';
import { sha256 } from '@noble/hashes/sha256';

import { colors, spacing, radii, fontSize, useThemedStyles, type AppearancePreference } from '../../src/theme';
import { useStore } from '../../src/store/useStore';
import { ScreenTitle, Card, SectionLabel, ToggleRow, Button, Divider, Mono, NavRow } from '../../src/components/ui';
import { getDeviceKey, regenerateDeviceKey } from '../../src/lib/deviceKey';
import {
  appAttestSupported,
  attestThisDevice,
  attestThisDeviceLocally,
  clearAttestation,
  getAttestState,
  getAttestServerUrl,
  setAttestServerUrl,
  type AttestState,
} from '../../src/lib/appAttest';
import { enclaveGetPublicKey } from '../../src/lib/enclave';
import { pqEnclaveRefusal, pqEnrollmentInfo, pqKeyStatusLine, pqListingStale, PQ_LISTING_STALE } from '../../src/lib/pqKeyStore';
import { archiveAnchorCounts } from '../../src/lib/archiveAnchorStore';
import { archiveAnchorLine } from '../../src/lib/archiveAnchor';
import {
  getOrgCredential, clearOrgCredential, orgCertChainForKey, type OrgCredential,
} from '../../src/lib/orgCert';
import {
  clearSiteCredential, siteCredentialForKey, type SiteCredential,
} from '../../src/lib/siteCredential';
import {
  clearPersonalCredential, personalCertChainForKey, getPersonalCredential,
  type PersonalCredential,
} from '../../src/lib/personalCert';
import { base64ToBytes, bytesToHex } from '../../src/lib/bytes';
import { hasPasscode, removePasscode } from '../../src/vault/passcode';
import { downgradeVaultKeyAcl } from '../../src/vault/vaultFs';
import { destroyVault, vaultBackupExclusion } from '../../src/vault/vaultFs';
import { subscribeDiagnostics, clearDiagnostics, logDiagnostic, type DiagnosticEvent } from '../../src/lib/diagnosticsLog';
import { getExhibitDebugFlags, setExhibitDebugFlag, type ExhibitDebugFlagKey, type ExhibitDebugFlags } from '../../src/lib/exhibitCamera';

/** Fingerprint of the plain Enclave signing key — the key attestation binds. */
function enclaveFingerprint(): string {
  try {
    const pub = enclaveGetPublicKey();
    return pub ? bytesToHex(sha256(pub)) : '';
  } catch {
    return '';
  }
}


/**
 * Scroll position, kept at MODULE scope on purpose. Toggling Device
 * appearance flips the effective scheme, and the root layout remounts the
 * navigator on scheme change (app/_layout.tsx `key={scheme}` — load-bearing
 * for module-scope styles, so it stays). That remount is what used to throw
 * this list back to the top. The screen re-mounts, reads the saved offset,
 * and restores it — the list itself is never keyed or remounted here.
 */
let settingsScrollY = 0;

export default function SettingsScreen() {
  const scrollRef = useRef<React.ComponentRef<typeof ScrollView>>(null);

  // Tapping the active tab returns to the top, the same as Inspect.
  const navigation = useNavigation();
  useEffect(() => {
    const unsub = navigation.addListener('tabPress' as never, () => {
      scrollRef.current?.scrollTo({ y: 0, animated: true });
    });
    return unsub;
  }, [navigation]);
  const styles = useThemedStyles(buildStyles);
  const router = useRouter();
  const { settings, saveSettings, passcodeSet, setPasscodeSet, setUnlocked, bumpVault } = useStore();
  const [fingerprint, setFingerprint] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [keyBackend, setKeyBackend] = useState<'secure-enclave-attested' | 'secure-enclave' | 'software' | ''>('');
  const [attestState, setAttestState] = useState<AttestState | null>(null);
  const [attestServer, setAttestServer] = useState('');
  const [attestBusy, setAttestBusy] = useState(false);
  const [showRegistryInput, setShowRegistryInput] = useState(false);
  const [biometricsAvailable, setBiometricsAvailable] = useState(false);
  // Session soak: cycles run so far, and the report when it stops.
  const [soakProgress, setSoakProgress] = useState<number | null>(null);
  const [soakResult, setSoakResult] = useState<SoakReport | null>(null);
  const soakCancel = useRef(false);
  const [orgCred, setOrgCred] = useState<OrgCredential | null>(null);
  const [orgStale, setOrgStale] = useState(false);
  const [siteCred, setSiteCred] = useState<SiteCredential | null>(null);
  const [personalCred, setPersonalCred] = useState<PersonalCredential | null>(null);
  // PQ record-signature layer: enrollment info for display only.
  const [pqLine, setPqLine] = useState<string | null>(null);
  const [pqFp, setPqFp] = useState<string | null>(null);
  // Archive re-anchoring: captures whose full record is not yet in a
  // Bitcoin-confirmed tree (src/lib/archiveAnchorStore.ts).
  const [anchorLine, setAnchorLine] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  // The diagnostics log: the record of capture/seal events that toasts
  // can't be (they fade; this persists).
  const [diagnostics, setDiagnostics] = useState<DiagnosticEvent[]>([]);
  // Wave-7 isolation switches — null until the native flags are read.
  const [debugFlags, setDebugFlags] = useState<ExhibitDebugFlags | null>(null);

  useEffect(() => subscribeDiagnostics(setDiagnostics), []);
  useEffect(() => {
    getExhibitDebugFlags().then(setDebugFlags).catch(() => {});
  }, []);

  // 0.20.9: the SDK-quarantine listing. The 0.20.2 forensic quarantine
  // writes rejected Swift-SDK bytes to Documents/sdk-quarantine/, but the
  // app container is NOT file-shared (UIFileSharingEnabled unset) — without
  // an in-app affordance those bytes could not leave the phone at all (a
  // real 0.20.2 design gap: it stranded the video SIGNATURE_INVALID file
  // that blocks the migration). Refreshed on every focus; any read error
  // renders as an empty list (the block below renders nothing then — never
  // a dead row).
  const [quarantine, setQuarantine] = useState<{ name: string; size: number }[]>([]);
  const refreshQuarantine = useCallback(async () => {
    try {
      const dir = `${FileSystem.documentDirectory ?? ''}sdk-quarantine/`;
      const names = await FileSystem.readDirectoryAsync(dir);
      const files: { name: string; size: number }[] = [];
      for (const n of names) {
        const info = await FileSystem.getInfoAsync(dir + n);
        if (info.exists) files.push({ name: n, size: info.size });
      }
      // Epoch-millisecond filenames: lexical sort IS chronological — newest first.
      files.sort((a, b) => b.name.localeCompare(a.name));
      setQuarantine(files);
    } catch {
      setQuarantine([]);
    }
  }, []);
  useFocusEffect(useCallback(() => {
    void refreshQuarantine();
  }, [refreshQuarantine]));

  /** Export one quarantined file through the OS share sheet — a COPY leaves; the original stays until Clear. */
  const shareQuarantineFile = useCallback(async (name: string) => {
    const path = `${FileSystem.documentDirectory ?? ''}sdk-quarantine/${name}`;
    const mimeType = name.endsWith('.mp4') ? 'video/mp4' : name.endsWith('.png') ? 'image/png' : 'image/jpeg';
    try {
      if (await Sharing.isAvailableAsync()) {
        await Sharing.shareAsync(path, { mimeType, dialogTitle: 'Export quarantined SDK bytes' });
      }
    } catch (e) {
      logDiagnostic({ t: Date.now(), kind: 'seal', outcome: 'failed', message: `SDK quarantine export failed for ${name}: ${e instanceof Error ? e.message : String(e)}` });
    }
  }, []);

  /** Delete the whole quarantine — the files are forensic-only; this is the disk-reclaim path. */
  const clearQuarantine = useCallback(async () => {
    try {
      await FileSystem.deleteAsync(`${FileSystem.documentDirectory ?? ''}sdk-quarantine/`, { idempotent: true });
      logDiagnostic({ t: Date.now(), kind: 'seal', outcome: 'info', message: 'SDK quarantine cleared by hand (rejected SDK bytes deleted unviewed)' });
    } finally {
      void refreshQuarantine();
    }
  }, [refreshQuarantine]);

  /**
   * Flip one wave-7 flag. Local state updates ONLY on {applied: true} —
   * a rejected flip leaves the switch where it was (the persisted native
   * value), never an optimistic lie. Applied to the NEXT session build;
   * the footnote under the switches says so.
   */
  const handleDebugFlag = (key: ExhibitDebugFlagKey, value: boolean) => {
    void (async () => {
      const res = await setExhibitDebugFlag(key, value).catch(() => ({ applied: false, reason: 'error' }));
      // 0.18.4-R5: a flip is recorded in the on-device log either way — the
      // log then answers "did my switch take?" without guessing — and a
      // rejection is STATED, never a silent snap-back of the switch.
      logDiagnostic({
        t: Date.now(),
        kind: 'camera',
        outcome: 'info',
        message: res.applied
          ? `diagnostics switch set: ${key}=${value} (applies at next session rebuild)`
          : `diagnostics switch REJECTED: ${key}=${value} (${res.reason ?? 'unknown'}) — stored value unchanged`,
      });
      if (res.applied) {
        setDebugFlags((f) => ({
          photoConnectionRotation: f?.photoConnectionRotation ?? false,
          photoMaxDimensionsPolicy: f?.photoMaxDimensionsPolicy ?? true,
          ...f,
          [key]: value,
        }));
      } else {
        Alert.alert(
          'Switch not applied',
          `The camera module refused ${key}=${value} (${res.reason ?? 'unknown'}). The stored value is unchanged.`,
        );
      }
    })();
  };

  // 0.18.4-R3: which diagnostics switches differ from their native defaults
  // (absent key = default). Drives the banner above the switches.
  const nonDefaultFlags = debugFlags
    ? (Object.keys(DEBUG_FLAG_DEFAULTS) as ExhibitDebugFlagKey[]).filter(
        (k) => (debugFlags[k] ?? DEBUG_FLAG_DEFAULTS[k]) !== DEBUG_FLAG_DEFAULTS[k]
      )
    : [];

  useEffect(() => {
    getDeviceKey().then((k) => {
      setFingerprint(k.fingerprint);
      setPublicKey(k.publicKeyBase64);
      setKeyBackend(k.backend);
    }).catch(() => {});
    // Attestation is set-and-forget (0.18.0): the launch path ensures it
    // silently; here we simply read the stored state for display.
    getAttestState().then(setAttestState).catch(() => {});
    getAttestServerUrl().then((u) => setAttestServer(u ?? ''));
    (async () => {
      const hw = await LocalAuthentication.hasHardwareAsync();
      const enrolled = await LocalAuthentication.isEnrolledAsync();
      setBiometricsAvailable(hw && enrolled);
    })();
    hasPasscode().then(setPasscodeSet);
  }, []);

  // Signer Information is re-read on focus: the setup screens report back
  // only through these rows, and a stale row reads as a setup that failed.
  useFocusEffect(
    useCallback(() => {
      let alive = true;
      void (async () => {
        const [pqInfo, pqRefusal, counts] = await Promise.all([
          pqEnrollmentInfo(),
          pqEnclaveRefusal().catch(() => null),
          archiveAnchorCounts(),
        ]);
        if (!alive) return;
        setPqLine(pqKeyStatusLine(pqInfo, pqRefusal));
        setPqFp(pqInfo?.fingerprint ?? null);
        setAnchorLine(counts ? archiveAnchorLine(counts) : null);
      })();
      void (async () => {
        const key = await getDeviceKey().catch(() => null);
        const [cred, personal] = await Promise.all([getOrgCredential(), getPersonalCredential()]);
        if (!alive) return;
        setOrgCred(cred);
        setPersonalCred(personal);
        if (!key) return;
        const pub = base64ToBytes(key.publicKeyBase64);
        const [orgChain, personalChain, site] = await Promise.all([
          orgCertChainForKey(pub),
          personalCertChainForKey(pub),
          siteCredentialForKey(key.publicKeyBase64),
        ]);
        if (!alive) return;
        setOrgStale(orgChain === 'stale');
        if (personalChain === 'stale') setPersonalCred(null);
        setSiteCred(site === 'stale' ? null : site);
      })();
      return () => {
        alive = false;
      };
    }, []),
  );

  /**
   * What the mode will actually put on a capture. 'personal' with nothing
   * installed resolves to no name, and saying so here is the only honest
   * reading of that state.
   */
  const hasPersonalIdentity = !!(personalCred?.info.subjectCN ?? siteCred?.organization);
  const hasOrgIdentity = !!orgCred && !orgStale;
  const identitySummary = (() => {
    if (settings.identityMode === 'anonymous') return 'No name on captures.';
    if (settings.identityMode === 'organization') {
      return orgCred && !orgStale
        ? `Signed with your ${orgCred.info.subjectOrg ?? orgCred.info.issuerOrg ?? orgCred.info.issuerCN ?? 'organization'} credential.`
        : 'Organization selected, but no credential is installed.';
    }
    const name = personalCred?.info.subjectCN ?? siteCred?.organization ?? null;
    return name ? `Captures carry ${name}.` : 'Personal selected, but no credential is installed.';
  })();

  /** Copies the public key + fingerprint so it can be published anywhere. */
  const copyPublicKey = async () => {
    await Clipboard.setStringAsync(
      `Source Kit device key\nalg: ES256 (P-256)\nfingerprint (SHA-256): ${fingerprint}\npublic key (base64): ${publicKey}`
    );
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const handleAttest = async () => {
    const url = attestServer.trim().replace(/\/+$/, '');
    setAttestBusy(true);
    try {
      // Registry when one is deliberately configured (orgs); otherwise the
      // local-challenge path — the same binding math, no server at all.
      const state = url
        ? await (async () => { await setAttestServerUrl(url); return attestThisDevice(url); })()
        : await attestThisDeviceLocally();
      setAttestState(state);
      Alert.alert('Hardware attested', 'Apple certified this device and app, and the attestation is now bound to your signing key. Future captures carry it in their C2PA manifest.');
    } catch (e) {
      setAttestState(null);
      Alert.alert('Attestation failed', `${String(e)}\n\nSigning still works; attestation is an upgrade, not a requirement. It retries automatically at every launch.`);
    } finally {
      setAttestBusy(false);
    }
  };

  /**
   * Turning the ledger anchor off costs something a person cannot get back
   * later: captures made while it is off have no independent upper bound on
   * their time, and no setting can retro-anchor them. So the switch asks.
   */
  const confirmDisableLedger = () => {
    Alert.alert(
      'Turn off blockchain timestamping?',
      'New captures will carry only the phone\u2019s own clock and any timestamp authority that answers. Nothing can anchor them to the ledger afterwards.',
      [
        { text: 'Keep it on', style: 'cancel' },
        { text: 'Turn off', style: 'destructive', onPress: () => saveSettings({ otsEnabled: false }) },
      ],
    );
  };

  const confirmRotateKey = () => {
    Alert.alert(
      'Rotate signing key?',
      'A new device identity is generated and the old private keys, the post-quantum key included, are destroyed. Past attestations remain verifiable against the old fingerprints, but new captures will sign with the new keys.',
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Rotate',
          style: 'destructive',
          onPress: async () => {
            const k = await regenerateDeviceKey();
            setFingerprint(k.fingerprint);
            setPublicKey(k.publicKeyBase64);
            setPqLine(null); // the next capture enrolls a new post-quantum key
            setPqFp(null);
            setAttestState(await getAttestState().catch(() => null));
            if (orgCred) setOrgStale(true); // credential was issued for the old key
          },
        },
      ]
    );
  };

  const confirmRemovePasscode = () => {
    Alert.alert('Remove passcode?', 'The app will no longer lock on open. The collection stays encrypted at rest.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Remove',
        style: 'destructive',
        onPress: async () => {
          await removePasscode();
          await downgradeVaultKeyAcl().catch(() => {});
          setPasscodeSet(false);
        },
      },
    ]);
  };

  const confirmEraseAll = () => {
    Alert.alert(
      'Erase everything?',
      'Collection media, attestations, settings, passcode, and the device signing key are permanently destroyed. There is no recovery.',
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Erase everything',
          style: 'destructive',
          onPress: () => {
            Alert.alert('Are you absolutely sure?', 'This is irreversible.', [
              { text: 'Cancel', style: 'cancel' },
              {
                text: 'Yes, erase',
                style: 'destructive',
                onPress: async () => {
                  await destroyVault();
                  await removePasscode();
                  await clearOrgCredential();
                  await clearSiteCredential();
                  await clearPersonalCredential();
                  await clearAttestation().catch(() => {}); // no stale attestation survives the wipe
                  setAttestState(null);
                  setOrgCred(null);
                  setOrgStale(false);
                  setSiteCred(null);
                  setPersonalCred(null);
                  await saveSettings({
                    identityMode: 'anonymous',
                    assignmentId: '',
                    saveToCameraRoll: false,
                    biometricsEnabled: false,
                  });
                  setPasscodeSet(false);
                  setUnlocked(true);
                  const k = await regenerateDeviceKey();
                  setFingerprint(k.fingerprint);
                  setPublicKey(k.publicKeyBase64);
                  bumpVault();
                  Alert.alert('Erased', 'All Source Kit data on this device has been destroyed.');
                },
              },
            ]);
          },
        },
      ]
    );
  };

  const attested = attestState != null;
  const attestationBound = attested && attestState.boundFingerprint === enclaveFingerprint();
  /**
   * One line for the key: where it is held, and who vouched for the app
   * that made it. Two facts, one sentence, and never a claim the device
   * cannot support — a software key says so, and an unattested Enclave key
   * says that too rather than staying quiet about it.
   */
  /**
   * One row now stands for both certificate routes. A personal certificate
   * names a person and an organization credential names a masthead, so the
   * row shows whichever is installed and names the person first when both
   * are.
   */
  const certificateEmpty = !personalCred && (!orgCred || orgStale);
  const certificateValue = personalCred
    ? personalCred.info.subjectCN ?? 'Installed'
    : orgCred && !orgStale
      ? orgCred.info.subjectOrg ?? orgCred.info.subjectCN ?? 'Installed'
      : orgStale
        ? 'Unused'
        : 'Not set up';

  const staleAttestation = attested && !attestationBound;
  const keyProvenance =
    keyBackend === 'software'
      ? 'Held by the OS keychain, in software.'
      : keyBackend === '' || keyBackend == null
        ? '…'
        : staleAttestation
          ? 'Held in the Secure Enclave. The attestation predates this key.'
          : attestationBound || keyBackend === 'secure-enclave-attested'
            ? 'Held in the Secure Enclave, attested by Apple.'
            : 'Held in the Secure Enclave. Not attested by Apple.';

  return (
    <SafeAreaView style={styles.safe} edges={['top']}>
      <ScrollView
        ref={scrollRef}
        automaticallyAdjustKeyboardInsets
        contentContainerStyle={styles.scroll}
        keyboardShouldPersistTaps="handled"
        scrollEventThrottle={16}
        onScroll={(e) => {
          settingsScrollY = e.nativeEvent.contentOffset.y;
        }}
        onContentSizeChange={() => {
          // Restore after a scheme-flip remount; a no-op on first mount (0)
          // and effectively a no-op while interacting (the offset tracks the
          // user's own scroll via onScroll).
          if (settingsScrollY > 0) scrollRef.current?.scrollTo({ y: settingsScrollY, animated: false });
        }}
      >
        <ScreenTitle title="Settings" tag="in beta" subtitle="Signed and stored locally. Nothing uploads." />

        {/* 1. Notice — the beta status, bold and first, plus the feedback link. */}
        <Card style={styles.betaCard}>
          <View style={styles.betaRow}>
            <Ionicons name="flask-outline" size={18} color={colors.textDim} />
            <View style={{ flex: 1, gap: spacing.xs }}>
              <Text style={styles.betaLead}>
                PLEASE READ{'  '}
                <Text style={styles.betaText}>
                  Source Kit is <Text style={styles.betaEm}>in beta</Text>. Its cryptographic and privacy claims cannot
                  be verified until a full security audit is complete.{' '}
                </Text>
                <Text
                  style={styles.feedbackLink}
                  onPress={() => void Linking.openURL('mailto:enbenpi@gmail.com?subject=Source%20Kit%20feedback')}
                  suppressHighlighting
                >
                  Please share feedback →
                </Text>
              </Text>
            </View>
          </View>
        </Card>

        {/* 2. Device key — one header, the key, two buttons, one line.
            Where the key lives and who attested it are two facts, and they
            are stated once, together, in the grammar Inspect uses: a fact
            and who established it. The old panel said each of them twice. */}
        <SectionLabel text="Device key" />
        <Card>
          <View style={styles.fingerprintBox}>
            <Mono size="sm" color={colors.accent}>{fingerprint || '…'}</Mono>
          </View>
          <View style={styles.rowButtons}>
            <Button small tone="secondary" icon="copy-outline" label={copiedKey ? 'Copied' : 'Copy key'} onPress={() => void copyPublicKey()} />
            <Button small tone="secondary" icon="refresh-outline" label="Rotate key" onPress={confirmRotateKey} />
          </View>
          <Text style={styles.rowDetail}>{keyProvenance}</Text>
          {pqLine ? <Text style={styles.rowDetail}>{pqLine}</Text> : null}
          {/* After a re-enrollment the website still names the old PQ key,
              and readers would see new captures as signed by an unlisted
              one until the document is published again. */}
          {pqListingStale(pqFp, siteCred?.pqFingerprint) ? (
            <Text style={styles.rowDetail}>{PQ_LISTING_STALE}</Text>
          ) : null}
          {/* Face ID on every seal. A separate Enclave key that needs a face
              for each signature. Apple's attestation stays bound to the
              everyday key, so the trade is stated on the row, not hidden. */}
          <ProofToggle
            icon="scan-outline"
            label="Face ID on every seal"
            sub={biometricsAvailable
              ? 'A separate hardware key that needs Face ID for each capture. Files then read Face ID approved instead of Attested, and a certificate issued for the everyday key is not used.'
              : 'Face ID is not set up on this device.'}
            value={settings.biometricSigning && biometricsAvailable}
            onChange={(v) => saveSettings({ biometricSigning: v })}
            disabled={!biometricsAvailable}
          />
          {/* Re-attest appears for one condition only: an attestation that
              predates the key now in use. It is a fix for a real state, not
              a button that sits there. */}
          {staleAttestation ? (
            <View style={styles.rowButtons}>
              <Button small tone="secondary" icon="shield-checkmark-outline" label={attestBusy ? 'Attesting…' : 'Re-attest'} onPress={() => void handleAttest()} disabled={attestBusy} />
            </View>
          ) : null}
          {/* App Attest runs itself at launch. It is worth a control only
              when it has not succeeded, and then only to retry now. */}
          {appAttestSupported() && !attested ? (
            <>
              <View style={styles.rowButtons}>
                <Button small tone="secondary" label={attestBusy ? 'Attesting…' : 'Retry attestation'} onPress={() => void handleAttest()} disabled={attestBusy} />
              </View>
              <Pressable onPress={() => setShowRegistryInput((s) => !s)} hitSlop={6}>
                <Text style={styles.registryToggle}>{showRegistryInput ? 'Hide registry option' : 'Use an organization registry instead'}</Text>
              </Pressable>
              {showRegistryInput ? (
                <TextInput
                  style={styles.input}
                  placeholder="Registry URL (your choice; none bundled)"
                  placeholderTextColor={colors.textDim}
                  value={attestServer}
                  onChangeText={setAttestServer}
                  onBlur={() => void setAttestServerUrl(attestServer)}
                  autoCapitalize="none"
                  autoCorrect={false}
                  keyboardType="url"
                />
              ) : null}
            </>
          ) : null}
        </Card>

        {/* 3. Signer Information — two routes, because a domain and a
            certificate answer different questions. What each one is, and how
            to get it, lives on the screen behind the row. */}
        <SectionLabel text="Signer Information" />
        <Card>
          <NavRow
            label="Website"
            value={siteCred ? siteCred.domain : 'Not set up'}
            detail="Add a file to your website to associate it with your identity."
            empty={!siteCred}
            onPress={() => router.push('/identity/website')}
          />
          <Divider />
          <NavRow
            label="Identity via certificate authority"
            value={certificateValue}
            detail="A certificate in your name, from an authority or your organization."
            empty={certificateEmpty}
            onPress={() => router.push('/identity/certificate')}
          />
          <Divider />
          <Text style={styles.rowDetail}>
            Website and identity are optional. You can still capture sealed photos anonymously.
          </Text>
        </Card>

        {/* 4. What gets recorded — one list, no group headings. The three
            toggles that seal WHO or WHERE you are keep the terracotta tint;
            everything below is evidence about the moment and reads sage. The
            color is the only distinction, which is all the distinction the
            list needs. */}
        <SectionLabel text="What gets recorded" />
        <Card>
          <ProofToggle
            icon="location-outline"
            label="Location"
            sub="Exact GPS coordinates at the shutter."
            tint={IDENTIFYING_TINT}
            value={settings.includeLocation}
            onChange={(v) => saveSettings({ includeLocation: v })}
          />
          {/* On means a name rides along; off means anonymous. Which name is
              the credential's business: the personal one, or the website's,
              or the organization's, whichever is installed. With none
              installed the switch has nothing to turn on, and says so. */}
          <ProofToggle
            icon="person-outline"
            label="Identity"
            sub={hasPersonalIdentity || hasOrgIdentity ? identitySummary : 'Add a credential below to put a name on captures.'}
            tint={IDENTIFYING_TINT}
            value={settings.identityMode !== 'anonymous'}
            onChange={(v) =>
              saveSettings({
                identityMode: !v ? 'anonymous' : hasPersonalIdentity ? 'personal' : hasOrgIdentity ? 'organization' : 'anonymous',
              })
            }
            disabled={!hasPersonalIdentity && !hasOrgIdentity}
          />
          <ProofToggle
            icon="wifi-outline"
            label="Wi-Fi"
            sub="Your router's hardware address (BSSID)."
            tint={IDENTIFYING_TINT}
            value={settings.includeWifi}
            onChange={(v) => saveSettings({ includeWifi: v })}
          />
          <ProofToggle
            icon="camera-outline"
            label="Multiple lenses"
            sub="Two rear cameras shoot at once."
            tint={EVIDENCE_TINT}
            recommended
            value={settings.captureEvidence.altView}
            onChange={(v) => saveSettings({ captureEvidence: { ...settings.captureEvidence, altView: v } })}
          />
          <ProofToggle
            icon="pulse-outline"
            label="Motion log"
            sub="Full-rate 100 Hz motion at the shutter."
            tint={EVIDENCE_TINT}
            recommended
            value={settings.includeSensors}
            onChange={(v) => saveSettings({ includeSensors: v })}
          />
          <ProofToggle
            icon="copy-outline"
            label="Shutter burst"
            sub="The frames around the shutter. Photos only."
            tint={EVIDENCE_TINT}
            value={settings.captureEvidence.ring}
            onChange={(v) => saveSettings({ captureEvidence: { ...settings.captureEvidence, ring: v } })}
          />
          <ProofToggle
            icon="text-outline"
            label="Transcript"
            sub="Speech-to-text on device. A/V only."
            tint={EVIDENCE_TINT}
            value={settings.includeTranscript}
            onChange={(v) => saveSettings({ includeTranscript: v })}
          />
          <ProofToggle
            icon="mic-outline"
            label="Raw audio"
            sub="Uncompressed audio during video."
            tint={EVIDENCE_TINT}
            value={settings.captureEvidence.rawPcm}
            onChange={(v) => saveSettings({ captureEvidence: { ...settings.captureEvidence, rawPcm: v } })}
          />
        </Card>

        {/* Its own block, in the sunk register. The Recommended chip
            collided with the switch, and a toggle that sits alone does not
            need a chip to say it matters. */}
        <Card style={styles.ledgerCard}>
          <ProofToggle
            icon="logo-bitcoin"
            label="Blockchain timestamping"
            tint={EVIDENCE_TINT}
            sub={
              'A hash of your capture goes into the Bitcoin ledger through OpenTimestamps. It proves the seal ' +
              'existed before that block, so nobody can later claim the photo was made after the fact. ' +
              'Free and anonymous.'
            }
            value={settings.otsEnabled}
            onChange={(v) => (v ? saveSettings({ otsEnabled: true }) : confirmDisableLedger())}
          />
          {anchorLine ? <Text style={styles.rowDetail}>{anchorLine}</Text> : null}
        </Card>

        {/* 5. Privacy & Security */}
        <SectionLabel text="Privacy & Security" />
        <Card>
          <View style={styles.rowBetween}>
            <View style={{ flex: 1 }}>
              <Text style={styles.rowTitle}>App lock</Text>
              <Text style={styles.rowDetail}>
                {passcodeSet ? 'On · Source Kit locks on open.' : 'No passcode set.'}
              </Text>
            </View>
            {passcodeSet ? (
              <Button small tone="secondary" label="Remove" onPress={confirmRemovePasscode} />
            ) : (
              <Button small tone="secondary" label="Set passcode" onPress={() => router.push('/set-passcode')} />
            )}
          </View>
          {passcodeSet ? (
            <ToggleRow
              label="Unlock with Face ID"
              detail={biometricsAvailable ? 'Face ID can unlock the app instead of the passcode.' : 'Face ID is not set up on this device.'}
              value={settings.biometricsEnabled && biometricsAvailable}
              onChange={(v) => saveSettings({ biometricsEnabled: v })}
            />
          ) : null}
          <Divider />
          <ToggleRow
            label="Save to Photos"
            detail="Keep a signed copy of each photo in the camera roll."
            value={settings.saveToCameraRoll}
            onChange={(v) => saveSettings({ saveToCameraRoll: v })}
          />
          <Divider />
          <View style={{ flex: 1 }}>
            <Text style={styles.rowTitle}>Collection storage</Text>
            <Text style={styles.rowDetail}>
              {vaultBackupExclusion() === 'excluded'
                ? 'The collection stays on this phone: it is left out of iCloud and computer backups, and its keys are tied to this phone, so it cannot be opened on a new phone. Export anything you need to keep.'
                : 'The collection’s keys are tied to this phone, so it cannot be opened on a new phone, even from a backup. Export anything you need to keep.'}
            </Text>
          </View>
          <Divider />
          <Button tone="secondary" icon="trash-outline" label="Erase all Source Kit data" onPress={confirmEraseAll} />
        </Card>

        {/* 6. Appearance — the only purely cosmetic setting in the app.
            Three choices, same row language as the rest of the board. */}
        <SectionLabel text="Appearance" />
        <Card>
          <View style={styles.appearanceTrack}>
            {APPEARANCE_OPTIONS.map((opt) => {
              const selected = settings.appearance === opt.value;
              return (
                <Pressable
                  key={opt.value}
                  onPress={() => void saveSettings({ appearance: opt.value })}
                  style={[styles.appearanceOption, selected && styles.appearanceOptionSelected]}
                  hitSlop={4}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                >
                  <Text style={[styles.appearanceOptionText, selected && styles.appearanceOptionTextSelected]}>
                    {opt.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        </Card>

        {/* 7. Diagnostics — what happened, newest first. Toasts fade in
            3 s; this log is the plain record of capture and seal events,
            error strings verbatim. */}
        <SectionLabel text="Diagnostics" />
        <Card>
          {/* 0.22.0: the migration is DONE — zero quarantines across the
              field trial, so the vendored c2pa-swift SDK seals every photo
              and video by default and the A/B toggle is gone (a switch that
              must never be turned off is not a choice). ANY SDK failure
              still falls back to the legacy hand-rolled engine with the
              reason logged, and the event log below names the engine that
              sealed each capture — so this card states facts, not
              promises. */}
          <Text style={styles.rowDetail}>
            Photos and video seal with c2pa-swift, the Content Authenticity Initiative&rsquo;s SDK. Audio seals with the Source Kit signer, as does any capture where c2pa-swift fails — the event log below names the engine that sealed each one.
          </Text>
          <Divider />
          {/* 0.18.4-R3: a flipped switch persists across app updates (only
              deleting the app resets the suite) and silently changes the
              camera pipeline under test. The banner states WHICH switches
              differ from defaults and how to reset — facts only, no verdict. */}
          {nonDefaultFlags.length > 0 ? (
            <View style={styles.flagNotice}>
              <Ionicons name="information-circle-outline" size={18} color={colors.textDim} />
              <View style={{ flex: 1, gap: spacing.xs }}>
                <Text style={styles.rowDetail}>
                  {`Differs from defaults: ${nonDefaultFlags
                    .map((k) => `${DEBUG_FLAG_LABELS[k]} (${debugFlags?.[k] ? 'on' : 'off'})`)
                    .join(', ')}.`}
                </Text>
                <Text style={styles.rowDetail}>
                  Diagnostics switches persist across app updates. Deleting the app resets them to defaults.
                </Text>
              </View>
            </View>
          ) : null}
          {/* Camera diagnostics switches — persisted natively (UserDefaults
              suite "exhibit.debug"; the 12 MP clamp defaults ON as of
              0.17.2, the others default off). A flip takes effect at the
              NEXT configureSession: the session rebuilds only in the
              camera tab's focus effect (photo connections and policies are
              constructed at session build), so the running session is
              untouched. The footnote says exactly that. */}
          {/* 0.18.5: the rotation (wave 5) and legacy-graph switches were
              pulled — both hunts were settled (the four-run matrix exonerated
              every toggle; the virtual graph was the proven path). 0.20.2
              REVERSED that: the graph default flipped back to multi-input
              (the virtual graph pinned zoom at 2×–4× in the field) and the
              legacy-virtual switch briefly earned its row again. 0.20.5
              retires the row for good — see below. */}
          {/* 0.18.6: the session-calibration switch is GONE — with the
              0.18.5 graph the secondary photo output is detached, so the
              one-shot could only ever harvest a primary-only calibration
              that no commitment path can use (the rig extrinsic needs both
              lenses), while remaining the named suspect for the dead
              secondary stream. The native one-shot is retired outright; the
              calibration block states 'unavailable' as it already did by
              default. Per-frame intrinsics ride frame attachments and were
              never behind the switch. */}
          <ToggleRow
            label="12 MP photo clamp"
            detail="Full-resolution photos capped at 12 MP. On by default; off reserves the full 48 MP photo stream on a live dual-camera graph, which costs the pipeline real bandwidth."
            value={debugFlags?.photoMaxDimensionsPolicy ?? true}
            onChange={(v) => handleDebugFlag('photoMaxDimensionsPolicy', v)}
          />
          {/* 0.20.5: the legacy virtual-graph switch is OUT of the
              interface — the multi-input graph (wide main, free zoom, fixed
              ultra-wide second view) is simply the better pipeline, and a
              persisted flip was contamination risk, not a feature. The flag
              itself stays in the native code (ExhibitCameraTypes.swift,
              marked do-not-use) and in DEBUG_FLAG_DEFAULTS/LABELS below, so
              the banner can still name a stale flipped suite value from an
              older build. */}
          <Text style={styles.rowDetail}>
            Switches apply the next time the camera session rebuilds: leave and reopen the camera tab, or relaunch the app.
          </Text>
          <Divider />
          {diagnostics.length === 0 ? (
            <Text style={styles.rowDetail}>No events recorded.</Text>
          ) : (
            diagnostics.map((e, i) => (
              <View key={`${e.t}-${i}`} style={styles.diagRow}>
                <Mono size="xs" color={colors.text}>
                  {`${new Date(e.t).toLocaleString()} · ${e.kind} · ${e.outcome}`}
                </Mono>
                {e.message ? (
                  <Mono size="xs" color={colors.textDim} style={styles.diagMessage}>{e.message}</Mono>
                ) : null}
              </View>
            ))
          )}
          {diagnostics.length > 0 ? (
            <View style={styles.rowButtons}>
              <Button small tone="secondary" icon="trash-outline" label="Clear" onPress={clearDiagnostics} />
            </View>
          ) : null}
          {/* 0.20.9: SDK-quarantine export. Rendered ONLY when rejected
              Swift-SDK bytes exist on disk — the row list IS the fact, never
              a placeholder. Export sends a copy through the share sheet;
              Clear deletes unviewed forensics to reclaim disk. */}
          {quarantine.length > 0 ? (
            <>
              <Divider />
              <Text style={styles.rowDetail}>
                {`SDK quarantine — ${quarantine.length} rejected file${quarantine.length === 1 ? '' : 's'}. Bytes the Swift SDK produced that failed their own self-check: kept for forensics, never sealed, never in Exhibits. Export sends a copy through the share sheet.`}
              </Text>
              {quarantine.map((f) => (
                <View key={f.name} style={styles.rowButtons}>
                  <Button
                    small
                    tone="secondary"
                    icon="share-outline"
                    label={`${f.name} · ${(f.size / 1048576).toFixed(1)} MB`}
                    onPress={() => void shareQuarantineFile(f.name)}
                  />
                </View>
              ))}
              <View style={styles.rowButtons}>
                <Button small tone="secondary" icon="trash-outline" label="Clear quarantine" onPress={() => void clearQuarantine()} />
              </View>
            </>
          ) : null}
          {/* Session soak. The camera's failure mode is an ordering bug
              between queues, so it only appears when a session is really
              built and torn down, repeatedly, on real hardware. Nothing in
              CI reaches it: the suites shim every native import and the
              compile gate cannot see a lifetime. This is the check that
              can. */}
          <View style={styles.soakBlock}>
            <Text style={styles.rowTitle}>Session soak</Text>
            <Text style={styles.rowDetail}>
              Configures and stops the camera 40 times, alternating front and back. The session is
              rewired in place each time, which is the path a facing flip takes. Watch for a stop that
              gets slower each cycle, an error that fires twice, or a first frame from the previous
              camera. Background and foreground the app while it runs to cover the other path.
            </Text>
            {soakProgress !== null ? (
              <Text style={styles.rowDetail}>{`Running — ${soakProgress} of 40 cycles`}</Text>
            ) : soakResult ? (
              <Text style={[styles.rowDetail, soakResult.stoppedBy ? { color: colors.danger } : { color: colors.accent }]}>
                {describeSoak(soakResult)}
              </Text>
            ) : null}
            <View style={styles.rowButtons}>
              {soakProgress === null ? (
                <Button
                  small
                  tone="secondary"
                  icon="repeat-outline"
                  label="Run soak"
                  onPress={() => {
                    soakCancel.current = false;
                    setSoakResult(null);
                    setSoakProgress(0);
                    void runSessionSoak({
                      cycles: 40,
                      onCycle: (c) => setSoakProgress(c.index + 1),
                      shouldStop: () => soakCancel.current,
                    })
                      .then((r) => setSoakResult(r))
                      .catch((e) =>
                        setSoakResult({
                          completed: 0, requested: 40, slowestOpenMs: 0, slowestCloseMs: 0, totalMs: 0,
                          stoppedBy: e instanceof Error ? e.message : String(e),
                        }),
                      )
                      .finally(() => setSoakProgress(null));
                  }}
                />
              ) : (
                <Button small tone="secondary" icon="stop-outline" label="Stop" onPress={() => { soakCancel.current = true; }} />
              )}
            </View>
          </View>
          <Text style={styles.rowDetail}>
            The last 30 capture and seal events on this device. Error strings are verbatim. Nothing here leaves the device.
          </Text>
        </Card>

        {/* 0.20.4: the footer version was HARDCODED at 0.18.5 — four
            releases stale, and field reports quote it. Derived from the
            bundle now, like attest.ts's appVersion(). */}
        <Text style={styles.version}>{`Source Kit ${Constants.expoConfig?.version ?? '0.1.0'} · beta · on-device · no accounts`}</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

/**
 * 0.18.4-R3 (external camera-pipeline review R1): the native defaults for
 * every debug flag, mirrored for the non-default banner. A flag flipped and
 * left in the exhibit.debug suite survives TestFlight updates — only
 * deleting the app resets it — so a stale A/B switch can silently
 * contaminate field runs. The banner names each differing switch.
 */
const DEBUG_FLAG_DEFAULTS: Record<ExhibitDebugFlagKey, boolean> = {
  photoConnectionRotation: false,
  photoMaxDimensionsPolicy: true,
  depthCapture: true,
  thirdViewEnabled: false,
  legacyMultiInputGraph: false,
  legacyVirtualGraph: false,
};

/** Display labels for the banner, matching the toggle rows where one exists. */
const DEBUG_FLAG_LABELS: Record<ExhibitDebugFlagKey, string> = {
  photoConnectionRotation: 'Photo-connection rotation',
  photoMaxDimensionsPolicy: '12 MP photo clamp',
  depthCapture: 'Depth capture',
  thirdViewEnabled: 'Third view',
  legacyMultiInputGraph: 'Legacy dual-input graph (inert since 0.20.2)',
  legacyVirtualGraph: 'Legacy virtual graph',
};

// Toggle-board color language, paralleling the camera HUD icon palette
// (0.18.1): muted terracotta marks the identifying signals, sage green the
// evidence sinks. No pure yellow, no blue — the same anchors the HUD uses.
const IDENTIFYING_TINT = '#C08552'; // warm clay / terracotta
const EVIDENCE_TINT = '#809263';    // sage green

/** Appearance choices, in display order. 'device' is the default. */
const APPEARANCE_OPTIONS: { value: AppearancePreference; label: string }[] = [
  { value: 'device', label: 'Device' },
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
];


/** Toggle row — same icon+label language as the HUD and grid badges.
 *  0.18.2: subs are NEVER truncated (field report: ellipsized copy reads as
 *  a bug). Every sub reserves two lines (proofSubMin) so rows are evenly
 *  spaced whether the copy runs one line or two. */
function ProofToggle({ icon, label, sub, value, onChange, tint, disabled, recommended }: {
  icon: keyof typeof Ionicons.glyphMap;
  label: string;
  sub: string;
  value: boolean;
  onChange: (v: boolean) => void;
  tint?: string;
  disabled?: boolean;
  recommended?: boolean;
}) {
  const styles = useThemedStyles(buildStyles);
  const active = tint ?? colors.accent;
  return (
    <View style={[styles.proofRow, disabled && { opacity: 0.55 }]}>
      <Ionicons name={icon} size={20} color={value ? active : colors.textFaint} />
      <View style={styles.proofRowText}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: spacing.sm }}>
          <Text style={styles.rowTitle}>{label}</Text>
          {recommended ? (
            <View style={styles.recTag}>
              <Text style={styles.recTagText}>Recommended</Text>
            </View>
          ) : null}
        </View>
        <Text style={[styles.rowDetail, styles.proofSubMin]}>{sub}</Text>
      </View>
      <Switch
        value={value}
        onValueChange={onChange}
        disabled={disabled}
        trackColor={{ false: colors.border, true: active }}
        thumbColor={colors.text}
      />
    </View>
  );
}

const buildStyles = () => StyleSheet.create({
  safe: { flex: 1, backgroundColor: colors.bg },
  recTag: {
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 6,
    paddingHorizontal: 6,
    paddingVertical: 1,
  },
  recTagText: { color: colors.textDim, fontSize: 9, fontWeight: '700', letterSpacing: 0.3 },
  scroll: { padding: spacing.md, paddingBottom: spacing.xxl },
  betaCard: { backgroundColor: colors.surface2 },
  ledgerCard: { backgroundColor: colors.surface2 },
  flagNotice: {
    flexDirection: 'row',
    gap: spacing.sm,
    backgroundColor: colors.surface2,
    borderRadius: radii.sm,
    padding: spacing.sm,
  },
  betaRow: { flexDirection: 'row', gap: spacing.sm },
  betaLead: { color: colors.text, fontSize: fontSize.sm, lineHeight: 20, fontWeight: '800', letterSpacing: 0.3 },
  betaEm: { fontStyle: 'italic', fontWeight: '700' },
  betaText: { color: colors.text, fontSize: fontSize.sm, lineHeight: 20, fontWeight: '400' },
  feedbackLink: { color: colors.accent, fontSize: fontSize.sm, fontWeight: '700', marginTop: 2 },
  rowTitle: { color: colors.text, fontSize: fontSize.md, fontWeight: '600', letterSpacing: 0.2 },
  rowDetail: { color: colors.textDim, fontSize: fontSize.xs, marginTop: 4, lineHeight: 17 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: spacing.sm },
  soakBlock: { marginTop: spacing.md, paddingTop: spacing.md, borderTopWidth: 1, borderTopColor: colors.borderSoft },
  registryToggle: { color: colors.textDim, fontSize: fontSize.xs, fontWeight: '600', marginTop: spacing.sm },
  rowButtons: { flexDirection: 'row', gap: spacing.sm, flexWrap: 'wrap', marginTop: spacing.sm },
  aliasHeader: { flexDirection: 'row', alignItems: 'center', gap: spacing.sm },
  optionalTag: {
    backgroundColor: colors.accentSoft,
    borderRadius: radii.full,
    paddingHorizontal: 10,
    paddingVertical: 3,
  },
  optionalTagText: { color: colors.accent, fontSize: fontSize.xs, fontWeight: '700', letterSpacing: 0.4 },
  proofRow: { flexDirection: 'row', alignItems: 'center', gap: spacing.sm + 2, paddingVertical: spacing.sm },
  // Two lines of rowDetail (lineHeight 17) — reserved on every toggle sub
  // so one-line and two-line rows land at the same height.
  proofSubMin: { minHeight: 34 },
  // Appearance selector — one inset track, three pills; the selected pill
  // lifts to the card surface (the segmented-control register, no new
  // component for a single row).
  appearanceTrack: {
    flexDirection: 'row',
    backgroundColor: colors.surface2,
    borderRadius: radii.full,
    padding: 3,
    gap: 4,
    marginBottom: spacing.sm,
  },
  appearanceOption: {
    flex: 1,
    alignItems: 'center',
    paddingVertical: 8,
    borderRadius: radii.full,
  },
  appearanceOptionSelected: { backgroundColor: colors.surface },
  appearanceOptionText: { color: colors.textDim, fontSize: fontSize.sm, fontWeight: '600', letterSpacing: 0.2 },
  appearanceOptionTextSelected: { color: colors.text },
  proofRowText: { flex: 1 },
  piiCallout: { color: colors.warn, fontSize: fontSize.xs, lineHeight: 17, marginTop: spacing.sm },
  fingerprintBox: {
    backgroundColor: colors.bg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: colors.border,
    borderRadius: radii.md,
    padding: spacing.md,
    marginTop: spacing.md,
  },
  input: {
    backgroundColor: colors.bg,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: colors.border,
    borderRadius: radii.md,
    paddingHorizontal: spacing.md,
    paddingVertical: 10,
    color: colors.text,
    fontSize: fontSize.md,
    marginTop: spacing.sm,
  },
  diagRow: {
    paddingVertical: spacing.xs,
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderBottomColor: colors.borderSoft,
    gap: 2,
  },
  diagMessage: { lineHeight: 15 },
  version: {
    color: colors.textFaint,
    fontSize: fontSize.xs,
    textAlign: 'center',
    marginTop: spacing.xl,
  },
});
