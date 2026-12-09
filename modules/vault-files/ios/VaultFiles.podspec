Pod::Spec.new do |s|
  s.name           = 'VaultFiles'
  s.version        = '1.0.0'
  s.summary        = 'Source Kit local module: vault file attributes, atomic rename, monotonic clock'
  s.description    = 'Local Expo module for the Source Kit vault: marks vault folders excluded from iCloud and computer backups (NSURLIsExcludedFromBackupKey), renames a file over another with rename(2) so the replace is atomic, and reads CLOCK_MONOTONIC for the PIN lockout.'
  s.author         = 'noah-pi'
  s.homepage       = 'https://docs.expo.dev/modules/'
  s.platforms      = { :ios => '15.1' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.source_files = '**/*.{h,m,mm,swift,hpp,cpp}'
end
