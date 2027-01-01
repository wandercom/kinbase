//! A projection for an operator who already holds a trusted, closed Company
//! backup. The owner must authenticate the entire backup before opening it.
//! Pinning its root catches a mix-up, but cannot authenticate SQLite itself,
//! the admission history, or the absence of a later revocation.

use super::{db, reduction, trust};
use crate::crypto::PublicKey;
use crate::error::ContractError;
use crate::reducer::Verification;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn read(
    path: &Path,
    company: &str,
    root_sha256: &str,
    scope: &str,
) -> Result<Value, ContractError> {
    if company.trim().is_empty()
        || !crate::hash::is_sha256(root_sha256)
        || scope.is_empty()
        || scope.ends_with(':')
        || scope.contains(['*', '%', '?', '['])
        || scope.contains(char::is_whitespace)
        || scope.contains(char::is_control)
    {
        return Err(ContractError::invariant(
            "a Company, root digest and exact authority scope are required",
        ));
    }
    let db = open_backup(path)?;
    // Read provenance, revocations and facts at one SQLite snapshot.
    db.connection
        .execute_batch("PRAGMA trusted_schema=OFF; BEGIN DEFERRED")
        .map_err(db::sqlite_error("open read snapshot"))?;
    let root = pinned_root(&db, company, root_sha256)?;
    let trust = trust::load(&db, &root)?;
    let input = reduction::company_reducer_input(&db, &trust, &crate::time::now_rfc3339_millis())?;
    // Reduce the complete store first. Filtering the input could hide an
    // opposing head, a withdrawal or a governance decision in another scope.
    let view = crate::reducer::reduce(&input);
    let eligible: BTreeSet<_> = input
        .events
        .iter()
        .filter(|row| {
            let event = &row.event;
            row.verification == Verification::Verified
                && event.store_kind == "company"
                && event.authority_scope == scope
                && event
                    .raw
                    .as_ref()
                    .and_then(|raw| raw.get("company_id"))
                    .is_none_or(|id| id.as_str() == Some(company))
                && !trust.is_revoked_in(&event.signer, scope)
                && trust.verify_fact_signer(event) == Verification::Verified
        })
        .map(|row| (&row.event.event_id, &row.event.statement))
        .collect();
    let facts: Vec<_> = view
        .facts
        .iter()
        .filter(|fact| {
            fact.authority_scope == scope
                && fact.store_kind == "company"
                && fact.status == "current"
                && fact.trust == "trusted"
                && fact.stale_reasons.is_empty()
                && eligible.contains(&(&fact.event_id, &fact.statement))
        })
        .map(|fact| json!({"id": fact.event_id, "statement": fact.statement}))
        .collect();
    let value = json!({"schema": "kinbase-read-view/1", "facts": facts});
    crate::json::record_bytes(&value)?;
    Ok(value)
}

/// The root this store names, once the store is known to be this Company's.
pub(super) fn pinned_root(
    db: &db::CompanyDb,
    company: &str,
    root_sha256: &str,
) -> Result<PublicKey, ContractError> {
    if !db.has_table("meta")?
        || db.meta("schema_version")? != Some(db::COMPANY_SCHEMA_VERSION.to_string())
        || db.meta("company_id")?.as_deref() != Some(company)
    {
        return Err(ContractError::invariant(
            "wrong Company or unsupported backup schema",
        ));
    }
    let root = PublicKey::from_hex(&db.meta("root_public_key")?.unwrap_or_default())?;
    if crate::hash::sha256_text(&root.to_hex()) != root_sha256 {
        return Err(ContractError::invariant("Company root digest mismatch"));
    }
    Ok(root)
}

/// An ordinary read-only WAL connection may create or consume adjacent
/// journals. This interface accepts only a closed, independently verified
/// file in a directory the caller controls. The caller must keep it immutable.
pub(super) fn open_backup(path: &Path) -> Result<db::CompanyDb, ContractError> {
    let metadata = path
        .symlink_metadata()
        .map_err(|_| ContractError::invariant("Company backup is unavailable"))?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !path.is_absolute()
        || !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != owner
    {
        return Err(ContractError::invariant(
            "use an absolute path to an owner-only regular Company backup",
        ));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut companion = path.as_os_str().to_owned();
        companion.push(suffix);
        if !matches!(std::fs::symlink_metadata(companion), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(ContractError::invariant(
                "use a closed, checkpointed Company backup without sidecar files",
            ));
        }
    }
    // Only the driver options below may be interpreted as URI parameters.
    let name = path
        .to_str()
        .ok_or_else(|| ContractError::invariant("backup path must be UTF-8"))?
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    let connection = Connection::open_with_flags(
        format!("file:{name}?immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| ContractError::invariant("Company backup cannot be opened"))?;
    Ok(db::CompanyDb { connection })
}
