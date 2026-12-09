// Written with AI assistance. Verification: docs/PROVENANCE.md.
//
// UNBUILT: written without an iOS 26 SDK or device in reach. Every CryptoKit
// symbol used was checked against Apple's documentation (Dec 2026):
//   SecureEnclave.MLDSA65.PrivateKey  init(accessControl:) throws,
//     init<D: DataProtocol>(dataRepresentation:) throws,
//     let dataRepresentation: Data, let publicKey: MLDSA65.PublicKey,
//     func signature<D, C>(for: D, context: C) throws -> Data
//     (D, C: DataProtocol); iOS 26.0+
//   MLDSA65.PublicKey  var rawRepresentation: Data
//   SecureEnclave.isAvailable
// NOT confirmed by the documentation, and checked at run time instead:
//   - that signature(for:context:) is pure FIPS 204 ML-DSA with the
//     standard context framing (0 || len(ctx) || ctx || M), the framing
//     noble verifies. pqSigner.ts re-verifies every signature with noble
//     and the key store discards a key whose enrollment probe fails;
//   - that rawRepresentation is the 1952-byte FIPS 204 public key encoding
//     (enclavePqSigner rejects any other length).
// Storage follows Apple's "Storing CryptoKit keys in the keychain"
// (generic-password item holding dataRepresentation). Compile-gated on
// Swift 6.2 (Xcode 26) so an older toolchain builds the rest of the module
// and reports unavailable.
import Foundation
import Security
import CryptoKit

/**
 * The Secure Enclave ML-DSA-65 key for the record's post-quantum layer.
 *
 * One key per install. The private key is generated inside the Enclave and
 * never leaves it; what the keychain holds is `dataRepresentation`, an
 * opaque blob only this device's Enclave can turn back into a usable key.
 * Access control: usable while the device is unlocked, this device only,
 * private-key use only. No biometric flag: the PQ layer signs alongside the
 * P-256 record signature and gates nothing; the biometric choice applies to
 * the P-256 key (SecureEnclaveModule.swift).
 *
 * Signatures use the FIPS 204 context the JS verifier expects
 * (`verify.app/pq-layer-v1`). The bridge passes it and this file refuses any
 * other, so the key cannot be turned into a signer for another context. The
 * JS side re-verifies every signature with noble before using it.
 */
enum PqEnclaveKey {
  /// Generic-password item coordinates. Distinct from the P-256 keys, which
  /// are kSecClassKey items addressed by application tag.
  static let service = "com.verify.camera.pq-mldsa65"
  static let account = "enclave-key-v1"
  /// The record layer's FIPS 204 context (pq.ts PQ_CONTEXT_LABEL). The only one this key signs under.
  static let layerContext = Data("verify.app/pq-layer-v1".utf8)

  static func isAvailable() -> Bool {
    #if compiler(>=6.2)
      if #available(iOS 26, *) {
        return SecureEnclave.isAvailable
      }
    #endif
    return false
  }

  /// base64 raw FIPS 204 public key (1952 bytes); nil when no key blob is
  /// stored or the Enclave no longer accepts the stored blob (the key is
  /// lost; JS enrolls a new identity). Throws on a keychain failure (e.g.
  /// device locked), which JS must not read as "no key".
  static func publicKeyBase64() throws -> String? {
    #if compiler(>=6.2)
      if #available(iOS 26, *) {
        guard let data = try loadBlob() else { return nil }
        guard let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: data) else { return nil }
        return key.publicKey.rawRepresentation.base64EncodedString()
      }
    #endif
    return nil
  }

  /// Creates a FRESH key and replaces any stored blob with it. Never returns
  /// an existing key: the JS key store calls this only to enroll a new PQ
  /// identity, and a key that survived a delete must not come back. The new
  /// key is created before the old blob is touched, so a failed creation
  /// leaves the old key in place.
  static func generate() throws -> String {
    #if compiler(>=6.2)
      if #available(iOS 26, *) {
        guard SecureEnclave.isAvailable else { throw PqEnclaveError.unavailable }
        guard let access = SecAccessControlCreateWithFlags(
          nil,
          kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          [.privateKeyUsage],
          nil
        ) else {
          throw PqEnclaveError.accessControl
        }
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
        try store(key)
        return key.publicKey.rawRepresentation.base64EncodedString()
      }
    #endif
    throw PqEnclaveError.unavailable
  }

  /// ML-DSA-65 signature over `message` with the FIPS 204 `context`.
  static func sign(message: Data, context: Data) throws -> String {
    guard context == layerContext else { throw PqEnclaveError.badContext }
    #if compiler(>=6.2)
      if #available(iOS 26, *) {
        guard let data = try loadBlob() else { throw PqEnclaveError.noKey }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: data)
        let signature = try key.signature(for: message, context: context)
        return signature.base64EncodedString()
      }
    #endif
    throw PqEnclaveError.unavailable
  }

  static func delete() {
    SecItemDelete(baseQuery() as CFDictionary)
  }

  private static func baseQuery() -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }

  /// The stored blob; nil only when no item exists. Any other keychain
  /// status throws.
  private static func loadBlob() throws -> Data? {
    var query = baseQuery()
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else {
      throw PqEnclaveError.keychain(status)
    }
    return data
  }

  #if compiler(>=6.2)
    @available(iOS 26, *)
    private static func store(_ key: SecureEnclave.MLDSA65.PrivateKey) throws {
      SecItemDelete(baseQuery() as CFDictionary)
      var attributes = baseQuery()
      attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      attributes[kSecValueData as String] = key.dataRepresentation
      let status = SecItemAdd(attributes as CFDictionary, nil)
      guard status == errSecSuccess else { throw PqEnclaveError.keychain(status) }
    }
  #endif
}

enum PqEnclaveError: Error, LocalizedError {
  case unavailable
  case accessControl
  case noKey
  case badInput
  case badContext
  case keychain(OSStatus)

  var errorDescription: String? {
    switch self {
    case .unavailable: return "Secure Enclave ML-DSA needs iOS 26 and a build with the iOS 26 SDK"
    case .accessControl: return "Could not create keychain access control for the ML-DSA key"
    case .noKey: return "No Secure Enclave ML-DSA key exists yet"
    case .badInput: return "pqSign expects base64 message and context"
    case .badContext: return "The ML-DSA key signs only under the record layer's context"
    case .keychain(let s): return "Keychain error \(s) for the ML-DSA key blob"
    }
  }
}
