# Changelog

## [2.1.0] - 2026-06-20

### Added
- Thread-safety for `argon2_hasher` using constant `HASHER_MUTEX` instead of `||=`
- Custom logger support for non-Rails environments via `Devise::Models::Argon2.logger`
- Module inclusion guard (`self.included`) to prevent misconfiguration
- Validation for `argon2_options` input (types, ranges, profiles)
- Warning when `secret` exceeds 32 bytes
- Warning when `p_cost` exceeds 16
- `allow_bcrypt_fallback` option to explicitly disable BCrypt fallback
- Timing-safe dummy Argon2 verify at start of `valid_password?`
- `DUMMY_SECRET` frozen constant and memoized `dummy_hash` method (built from
  configured work factors, falling back to `default_work_factors` on broken
  config so timing parity with real hashes is preserved)
- `MAX_PASSWORD_BYTES` (4096) limit to prevent DoS via long passwords,
  configurable per-application via `argon2_options[:max_password_bytes]`
- `M_COST_LOG2_MAXIMUM` documented constant replacing the magic threshold
  `30` that auto-detects absolute vs log2 `m_cost` values
- Edge-case tests for thread-safety, nil/empty/garbage/non-String inputs
- Ruby 3.5 preview to CI matrix
- `reset_caches!` module method for thread-safe cache clearing in tests

### Fixed
- `normalize_m_cost` bit-shift overflow when using absolute m_cost values
- `normalize_m_cost` now raises `ArgumentError` on non-numeric input
- `legacy_verify` exception handling (rescue all errors gracefully)
- `defined?` replaced with `respond_to?` and version checks throughout
- Version comparison using `Gem::Version` constants instead of string comparison
- `reset_password` and `password=` now atomic for v1 users in database transaction
- `argon2_hasher` now uses `slice` to pass only known options to `Argon2::Password.new`
- `dummy_argon2_verify` now rescues both `ArgonHashFail` and `ArgumentError`
  (defense-in-depth against malformed input from the argon2 gem)
- `valid_password?` and `password_digest` now guard non-String input via
  `respond_to?(:bytesize)`, returning false / raising `ArgumentError`
  instead of `NoMethodError` for `Integer`, `Symbol`, `Array`, etc.
- `validate_profile!` now rescues `KeyError` from `Argon2::Profiles[]`
  alongside `NotImplementedError` for forward-compatibility
- `verify_argon2_v2` now uses consistent secret resolution with
  `argon2_hasher` — empty string secret is no longer silently replaced
  by pepper during verification
- `compute_work_factors` now raises `ArgumentError` immediately when
  `profile` is configured but argon2 < 2.3, instead of silently ignoring
  the profile and deferring the error to `argon2_hasher`

### Changed
- Extracted `set_password_with_v1_migration` to eliminate DRY violation
- Separated `configured_work_factors` into focused sub-methods
- Memoized `stored_work_factors` parsing in `outdated_work_factors?`
- Converted `valid_password?` to early-return pattern
- Cached `Gem::Version` objects as module-level constants
- SimpleCov now enforces minimum 90% coverage on CI
- Removed outdated `post_install_message`
- Marked `ARGON2_VERSION` as deprecated in favor of `VERSION`
- Replaced deprecated gemspec APIs (`git ls-files`, `test_files`, `executables`)
- Tightened `devise` dependency from `>= 4.0` to `>= 4.9` to match the
  versions actually tested in CI matrix
- `legacy_verify` now logs warnings for `BCrypt::Errors::InvalidSalt`
  and `InvalidCost` (previously silenced without logging)
- `validate_secret!` refactored to use early-return pattern for clarity
- `dummy_hash` now uses base64-encoded salt per Argon2 RFC 9106 spec
- Added documentation comment clarifying that `m_cost: 16` in legacy
  defaults is log2(KiB), i.e. 1 << 16 = 65536 KiB = 64 MiB
- Moved `require 'base64'` and `require 'logger'` from `model.rb` to
  `configuration.rb` where they are actually used

## [2.0.3] - 2025-03-23

### Fixed
- Fix bug where users would not be migrated from v1 when setting a password manually. (#21)

## [2.0.2] - 2024-09-30

### Changed
- When migrating users from v1 to v2, the `encrypted_password` update will no longer trigger callbacks (ie send email to users)

### Added
- Tests for newer dependency versions

## [2.0.1] - 2023-10-18

### Added
- Add Argon2 and devise to the test suite
- Add @moritzhoeppner as an author

### Fixed
- Fix work factors implementation

## [2.0.0] - 2023-10-16

### Added
- Expose Argon2 options for configuring hashing work factors
- Add support for migration v1 hashes
- Add support for migrating bcrypt hashes
- Add tests for Mongoid
- Add Changelog :)

### Changed
- Change salting / peppering mechanism
- Change CI from Travis to GitHub Actions

### Removed
- Remove `devise-encryptable` dependency
- Remove superflous dependency on devise `password_salt` column

Thank you to @moritzhoeppner for the significant contributions to this release!

