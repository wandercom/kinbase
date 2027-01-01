//! Admission for an operator who holds a closed Company backup and documents
//! that their authorities already signed. Nothing here can sign: the root and
//! authority keys stay with their owners, and only the public root is read,
//! from the store the caller pinned.

use super::{db, read_view, server};
use crate::error::ContractError;
use serde_json::{Value, json};
use std::path::Path;

const MAX_DOCUMENTS_BYTES: usize = 4 * 1024 * 1024;

/// Admit every document in order, or fail. Each admission commits by itself,
/// so a failed run leaves a partial file: work on a copy and discard it.
pub fn admit(
    path: &Path,
    company: &str,
    root_sha256: &str,
    documents: &Path,
) -> Result<Value, ContractError> {
    // Check the file and whose store it is before a connection that can write.
    let root = read_view::pinned_root(&read_view::open_backup(path)?, company, root_sha256)?;
    let bytes = crate::paths::read_bounded(documents, MAX_DOCUMENTS_BYTES, "signed documents")?;
    let mut signed = Vec::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let document = crate::json::parse_strict_value(line).map_err(|error| {
            ContractError::invariant(format!(
                "line {} is not canonical strict JSON ({error})",
                index + 1
            ))
        })?;
        signed.push(document);
    }
    let db = db::CompanyDb::connect(path)?;
    let mut admitted = Vec::new();
    for document in signed {
        let receipt = server::admit_signed(&db, &root, document)?;
        admitted.push(json!({
            "id": receipt.get("event_id").or_else(|| receipt.get("registry_digest")),
            "status": receipt.get("status"),
            "admission": receipt.get("admission"),
        }));
    }
    // Closing the last connection folds the write-ahead log into the file. A
    // caller that stores this file alone must not lose what it just admitted.
    db.connection
        .close()
        .map_err(|(_, error)| db::sqlite_error("close store")(error))?;
    drop(read_view::open_backup(path)?);
    Ok(json!({"schema": "kinbase-admission/1", "admitted": admitted}))
}
