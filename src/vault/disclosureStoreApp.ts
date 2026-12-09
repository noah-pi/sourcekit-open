// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * The app binding of the crypto-shredding disclosure store
 * (disclosureStore.ts): files in documentDirectory/disclosure/, item keys in
 * the keychain (WHEN_UNLOCKED_THIS_DEVICE_ONLY), the vault key's AAD-bound
 * seal from vaultFs.
 *
 * Wiring: sealQueue.vaultDisclosureStore() is the one store the burn
 * scheduler, the seal path and the disclosure screen use; it must return
 * appDisclosureStore(). The two formats must not be mixed: the older store
 * cannot read a v2 file, so a v2 file it is handed reads as "no state" and
 * its scheduled burn would never run.
 */

import * as FileSystem from 'expo-file-system/legacy';
import * as SecureStore from 'expo-secure-store';
import { randomBytes } from '@noble/hashes/utils';
import { base64ToBytes, bytesToBase64 } from '../lib/bytes';
import { readFileBytes, writeFileBytes } from '../lib/fileHash';
import { createShreddingDisclosureStore, type ShreddingDisclosureStore } from './disclosureStore';
import { vaultSealer, ITEM_KEY_OPTIONS } from './vaultFs';
import { renameReplacing } from './vaultNative';

const DISC_DIR = `${FileSystem.documentDirectory}disclosure/`;

async function moveReplacing(from: string, to: string): Promise<void> {
  if ((await renameReplacing(from, to)) === null) await FileSystem.moveAsync({ from, to });
}

let store: ShreddingDisclosureStore | null = null;

export function appDisclosureStore(): ShreddingDisclosureStore {
  if (store) return store;
  store = createShreddingDisclosureStore({
    fs: {
      list: () => FileSystem.readDirectoryAsync(DISC_DIR),
      async read(name) {
        const uri = `${DISC_DIR}${name}`;
        if (!(await FileSystem.getInfoAsync(uri)).exists) return null;
        return readFileBytes(uri);
      },
      async writeAtomic(name, bytes) {
        await FileSystem.makeDirectoryAsync(DISC_DIR, { intermediates: true }).catch(() => {});
        const tmp = `${DISC_DIR}${name}.tmp`;
        await writeFileBytes(tmp, bytes);
        await moveReplacing(tmp, `${DISC_DIR}${name}`);
      },
      move: (from, to) => moveReplacing(`${DISC_DIR}${from}`, `${DISC_DIR}${to}`),
      remove: (name) => FileSystem.deleteAsync(`${DISC_DIR}${name}`, { idempotent: true }),
    },
    keys: {
      async get(alias) {
        // A throw (keychain unavailable while the phone is locked) propagates:
        // the store must not read "unreadable" as "deleted".
        const v = await SecureStore.getItemAsync(alias, ITEM_KEY_OPTIONS);
        return v ? base64ToBytes(v) : null;
      },
      set: (alias, key) => SecureStore.setItemAsync(alias, bytesToBase64(key), ITEM_KEY_OPTIONS),
      delete: (alias) => SecureStore.deleteItemAsync(alias, ITEM_KEY_OPTIONS),
    },
    vault: vaultSealer,
    randomKey: () => randomBytes(32),
  });
  return store;
}
