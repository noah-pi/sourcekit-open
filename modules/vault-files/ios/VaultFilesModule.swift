// Written with AI assistance. Verification: docs/PROVENANCE.md.
import ExpoModulesCore
import Foundation

/**
 * Vault file plumbing that expo-file-system does not expose.
 *
 *   setExcludedFromBackup(path, excluded) -> Bool
 *     Sets NSURLIsExcludedFromBackupKey on a file or folder and returns the
 *     value read back. On a folder it covers everything inside, including
 *     files created later, but it is an attribute of that folder: a folder
 *     deleted and recreated must be marked again (the JS side re-marks on
 *     every ensureVaultDirs).
 *   isExcludedFromBackup(path) -> Bool
 *   renameReplacing(from, to)
 *     POSIX rename(2): replaces `to` atomically on APFS, so a reader sees the
 *     old file or the new one, never neither. expo-file-system's legacy
 *     moveAsync deletes the target first and then moves, which leaves a
 *     window with no file at all.
 *   monotonicMs() -> Double
 *     CLOCK_MONOTONIC in milliseconds: keeps counting through sleep, ignores
 *     changes to the wall clock, restarts at boot. For the PIN lockout.
 *
 * Paths may be file:// URIs (expo-file-system's form) or plain paths.
 */
public class VaultFilesModule: Module {
  private static func fileURL(_ path: String) throws -> URL {
    if path.hasPrefix("file://") {
      guard let url = URL(string: path), url.isFileURL else {
        throw Exception(name: "VaultFilesBadPath", description: "not a file URL: \(path)")
      }
      return url
    }
    return URL(fileURLWithPath: path)
  }

  public func definition() -> ModuleDefinition {
    Name("VaultFiles")

    AsyncFunction("setExcludedFromBackup") { (path: String, excluded: Bool) -> Bool in
      var url = try VaultFilesModule.fileURL(path)
      var values = URLResourceValues()
      values.isExcludedFromBackup = excluded
      try url.setResourceValues(values)
      // Read back through a fresh URL: URL caches resource values.
      let check = try VaultFilesModule.fileURL(path).resourceValues(forKeys: [.isExcludedFromBackupKey])
      return check.isExcludedFromBackup ?? false
    }

    AsyncFunction("isExcludedFromBackup") { (path: String) -> Bool in
      let url = try VaultFilesModule.fileURL(path)
      let values = try url.resourceValues(forKeys: [.isExcludedFromBackupKey])
      return values.isExcludedFromBackup ?? false
    }

    AsyncFunction("renameReplacing") { (from: String, to: String) in
      let src = try VaultFilesModule.fileURL(from).path
      let dst = try VaultFilesModule.fileURL(to).path
      if Foundation.rename(src, dst) != 0 {
        let code = errno
        throw Exception(name: "VaultFilesRenameFailed", description: "rename failed: \(String(cString: strerror(code)))")
      }
    }

    Function("monotonicMs") { () -> Double in
      return Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000.0
    }
  }
}
