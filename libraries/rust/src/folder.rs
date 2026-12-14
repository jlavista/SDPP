//! `sign_folder` (API.md section 2; the same rules as Python's `sign_folder`).

use crate::core::{MAX_FILE_DATA, Record, SignParams, parse, sign_line, split_sidecar, verify_signature};
use crate::embed;
use crate::error::{Error, Result};
use crate::keys::PrivateKey;
use crate::mldsa::Algorithm;
use sha2::{Digest, Sha512};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Records whose digest and ML-DSA signature still verify for `binding`; `None` if the payload is missing or any
/// record is malformed, stale or cryptographically invalid.
pub(crate) fn current_records(payload: Option<&[u8]>, digest: &[u8], binding: &str) -> Option<Vec<(Vec<u8>, Record)>> {
    let lines = split_sidecar(payload?).ok()?;
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let record = parse(std::str::from_utf8(&line).ok()?).ok()?;
        let algorithm = Algorithm::from_name(&record.algorithm)?;
        if record.digest != digest || !verify_signature(algorithm, &record, binding).ok()? {
            return None;
        }
        out.push((line, record));
    }
    Some(out)
}

fn joined(records: &[(Vec<u8>, Record)]) -> Vec<u8> {
    records.iter().flat_map(|(l, _)| l.iter().copied().chain(std::iter::once(b'\n'))).collect()
}

fn sort_key(rel: &Path) -> Vec<String> {
    rel.components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy().into_owned();
            if cfg!(windows) { s.to_lowercase() } else { s }
        })
        .collect()
}

fn is_symlink(ft: std::fs::FileType) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        ft.is_symlink() || ft.is_symlink_dir() || ft.is_symlink_file()
    }
    #[cfg(not(windows))]
    {
        ft.is_symlink()
    }
}

/// Regular files below `dir`, skipping symlinks (both directories and files) and dot-named entries.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let ft = entry.file_type()?;
        if is_symlink(ft) {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk(&path, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn sidecar_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".sdpp");
    PathBuf::from(s)
}

enum SidecarState {
    Missing,
    Symlink,
    File(Vec<u8>),
}

/// The first `MAX_FILE_DATA + 1` octets of `path` (enough to reject an oversized sidecar), checking `symlink_metadata`
/// first so a symlinked sidecar is never followed, overwritten or deleted.
fn read_optional(path: &Path) -> Result<SidecarState> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SidecarState::Missing),
        Err(e) => return Err(e.into()),
    };
    if is_symlink(meta.file_type()) {
        return Ok(SidecarState::Symlink);
    }
    let file = std::fs::File::open(path)?;
    let mut data = vec![];
    file.take(MAX_FILE_DATA as u64 + 1).read_to_end(&mut data)?;
    Ok(SidecarState::File(data))
}

/// Per file: the sidecar set S (records of `<file>.sdpp`) and the embedded set E each count only when all their
/// records are current. Skip if E holds this signer; with `embed_files`, embed when the block is usable and S holds
/// no other signer (then delete the sidecar); otherwise co-sign in the sidecar unless S already holds this signer.
pub(crate) fn sign_folder(
    folder: &Path,
    key: &PrivateKey,
    domain: &str,
    selector: &str,
    params: SignParams,
    embed_files: bool,
    warn: &dyn Fn(&str),
) -> Result<Vec<PathBuf>> {
    if !folder.is_dir() {
        return Err(Error::InvalidArgument(format!("{} is not a folder", folder.display())));
    }
    crate::core::owner(domain, selector)?;
    if let Some(pointer) = params.history_pointer {
        crate::core::check_history_pointer_value(pointer)?;
    }
    let pub_key = key.public_key();
    let is_mine = |r: &Record| r.domain == domain && r.selector == selector && r.public_key == pub_key;
    let has_mine = |records: &[(Vec<u8>, Record)]| records.iter().any(|(_, r)| is_mine(r));
    let mut files = vec![];
    walk(folder, &mut files)?;
    files.retain(|p| !p.extension().is_some_and(|e| e == "sdpp"));
    files.sort_by_cached_key(|p| sort_key(p.strip_prefix(folder).unwrap_or(p)));
    let mut written = vec![];
    for path in files {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let data = std::fs::read(&path)?;
        let sidecar = sidecar_path(&path);
        let sidecar_name = sidecar.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let existing = match read_optional(&sidecar)? {
            SidecarState::Symlink => {
                warn(&format!("{}: skipping because {sidecar_name} is a symlink", path.display()));
                continue;
            }
            SidecarState::Missing => None,
            SidecarState::File(bytes) => Some(bytes),
        };
        let whole = Sha512::digest(&data);
        let detached = current_records(existing.as_deref(), &whole, "detached").unwrap_or_default();
        // Why a file that could carry an embedded signature gets a sidecar instead.
        let mut fallback = None;
        let mut found = match embed::extract(&data, name.as_deref()) {
            Ok(found) => found,
            Err(e) if e.is_format() => {
                fallback = Some(e.to_string());
                None
            }
            Err(e) => return Err(e),
        };
        let digest = found.as_ref().map(|f| Sha512::digest(&f.content)).unwrap_or_default();
        let embedded = found
            .as_ref()
            .and_then(|f| current_records(f.payload.as_deref(), &digest, &f.format))
            .unwrap_or_default();
        if has_mine(&embedded) {
            continue;
        }
        if embed_files && found.is_some() && detached.iter().any(|(_, r)| !is_mine(r)) {
            found = None;
            fallback = Some(format!(
                "{sidecar_name} holds other signers' signatures, which embedding would invalidate by changing the file"
            ));
        }
        if let Some(found) = found.filter(|_| embed_files) {
            let line = sign_line(&digest, key, domain, selector, params, &found.format)?;
            let mut payload = joined(&embedded);
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
            match embed::rewrite(&data, name.as_deref(), &found, &payload) {
                Ok(signed) => {
                    std::fs::write(&path, signed)?;
                    if existing.is_some() {
                        std::fs::remove_file(&sidecar)?;
                    }
                    written.push(path);
                    continue;
                }
                Err(e) if e.is_format() => fallback = Some(e.to_string()),
                Err(e) => return Err(e),
            }
        }
        if has_mine(&detached) {
            continue;
        }
        if let Some(reason) = fallback.filter(|_| embed_files) {
            warn(&format!("{}: {reason}; signing in {sidecar_name} instead", path.display()));
        }
        let mut out = joined(&detached);
        out.extend_from_slice(sign_line(&whole, key, domain, selector, params, "detached")?.as_bytes());
        out.push(b'\n');
        split_sidecar(&out).map_err(|e| Error::Format(format!("{}: {e}", sidecar.display())))?;
        std::fs::write(&sidecar, out)?;
        written.push(sidecar);
    }
    Ok(written)
}