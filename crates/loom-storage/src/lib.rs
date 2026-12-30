#![forbid(unsafe_code)]
pub mod auth;
pub mod blob_store;
pub mod cache;
pub mod client;
pub mod config;
pub mod credentials;
pub mod error;
pub mod home;
pub mod index_cache;
pub mod lock;
pub mod migrations;
pub mod mirror;
pub mod pipeline;
pub mod server_store;
pub mod vendor;

pub use auth::{
    build_totp_uri, constant_time_eq, decrypt_secret, derive_aead_key, encrypt_secret,
    format_totp_manual_key, generate_pkce_verifier_and_challenge, generate_procedural_handle,
    generate_random_token, generate_recovery_codes, generate_salted_recovery_codes,
    generate_totp_secret, glob_match, hash_password, render_totp_qr_svg, scope_allows,
    sign_eddsa_jwt, sign_rs256_jwt, totp_code_at, verify_eddsa_jwt, verify_oidc_jwt,
    verify_password, verify_salted_recovery_code, verify_totp_code, AuditLogEntry, CreatedToken,
    GitHubPackageListing, OAuthIdentity, OAuthStateRecord, OidcClaims, OidcExchangeResponse,
    OidcJwk, OidcTrustPolicy, SessionMeta, TokenInfo, UserAccount, UserAuditEvent, UserSessionInfo,
    UserSigningKey,
};
pub use blob_store::{BlobStore, BlobStoreConfig};
pub use cache::{CacheStats, CacheVerifyReport, LocalCache};
pub use client::{
    FederatedClient, PackageDetailResponse, PackageSummary, RegistryClient, SearchResponse,
};
pub use config::{load_config, LoomConfig};
pub use credentials::{
    load_credentials, load_registry_credential, remove_token, resolve_access_token,
    resolve_session_token, resolve_token, save_login_session, save_token, CredentialsFile,
    RegistryCredential,
};
pub use error::StorageError;
pub use home::LoomHome;
pub use index_cache::BinaryIndexCache;
pub use lock::CacheFileLock;
pub use migrations::{
    backup_sqlite, latest_migration_version, migrate_down, migrate_up, migration_status,
    open_sqlite_wal, render_schema_sql, restore_sqlite, BackupReport, MigrationRecord,
    MigrationReport, SqlDialect,
};
pub use mirror::{
    create_airgap_bundle, import_airgap_bundle, sync_mirror, verify_airgap_bundle, BundleReport,
    MirrorOptions, MirrorSyncReport,
};
pub use pipeline::materialize_lockfile_parallel;
pub use server_store::{
    is_sudo_fresh, ClassStats, ConstraintIndexEntry, DocModule, FileDiffEntry, FileDiffLine,
    GraphEdge, GraphNode, HealthStats, PackageDocsResponse, PackageGraphResponse, ReverseDepRecord,
    ServerStorage, ServerStorageConfig, VersionDiffResponse,
};
pub use vendor::{vendor_packages, verify_vendored, VendorManifest, VendorReport};
