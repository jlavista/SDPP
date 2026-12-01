//! `sign_folder` (a port of `cli.sign_folder`).

use crate::core::{parse, sign_line, split_sidecar};
use crate::embed;
use crate::error::{Error, Result};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Records whose digest still matches the content; `None` if the payload is missing or any record is stale.
pub(crate) fn current_records(payload: Option<&[u8]>, digest: &[u8]) -> Option<Vec<Vec<u8>>> {
    let lines = split_sidecar(payload?).ok()?;
    for line in &lines {
        let record = parse(std::str::from_utf8(line).ok()?).ok()?;
        if record.digest != digest {
            return None;
        }
    }
    Some(lines)
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

fn sort_key(rel: &Path) -> Vec<String> {
    rel.components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy().into_owned();
            if cfg!(windows) {
                s.to_lowercase()
            } else {
                s
            }
        })
        .collect()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, out)?;
        } else if path.is_file() {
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

pub(crate) fn sign_folder(folder: &Path, key: &SigningKey, domain: &str, selector: &str, embed_files: bool) -> Result<Vec<PathBuf>> {
    if !folder.is_dir() {
        return Err(Error::InvalidArgument(format!("{} is not a folder", folder.display())));
    }
    let mine = format!("; d={domain}; s={selector}; ").into_bytes();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut files = vec![];
    walk(folder, &mut files)?;
    files.sort_by_cached_key(|p| sort_key(p.strip_prefix(folder).unwrap_or(p)));
    let mut written = vec![];
    for path in files {
        let rel = path.strip_prefix(folder).unwrap_or(&path);
        let dot = rel.components().any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
        if path.extension().is_some_and(|e| e == "sdpp") || dot {
            continue;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let data = std::fs::read(&path)?;
        let mut found = None;
        if embed_files {
            match embed::extract(&data, name.as_deref()) {
                Ok(f) => found = f,
                Err(e) if e.is_format() => {
                    eprintln!("warning: {}: {e}; using a .sdpp sidecar instead", path.display());
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(found) = found {
            let digest = Sha256::digest(&found.content);
            let lines = current_records(found.payload.as_deref(), &digest).unwrap_or_default();
            if lines.iter().any(|l| contains(l, &mine)) {
                continue;
            }
            let mut payload: Vec<u8> = lines.iter().flat_map(|l| l.iter().copied().chain([b'\n'])).collect();
            let line = sign_line(&digest, key, domain, selector, now, None, &found.format)?;
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
            let attempt = embed::insert(&data, name.as_deref(), &found.content, &payload)
                .and_then(|signed| embed::extract(&signed, name.as_deref()).map(|check| (signed, check)));
            match attempt {
                Err(e) if e.is_format() => {
                    eprintln!("warning: {}: {e}; using a .sdpp sidecar instead", path.display());
                }
                Err(e) => return Err(e),
                Ok((signed, check)) => {
                    if check.map_or(true, |c| c.content != found.content) {
                        return Err(Error::InvalidArgument(format!(
                            "{}: embedded signature did not round-trip",
                            path.display()
                        )));
                    }
                    std::fs::write(&path, signed)?;
                    let sidecar = sidecar_path(&path);
                    if sidecar.exists() {
                        let prior = current_records(Some(&std::fs::read(&sidecar)?), &digest);
                        if prior.map_or(true, |p| p.iter().all(|l| contains(l, &mine))) {
                            std::fs::remove_file(&sidecar)?;
                        } else {
                            eprintln!(
                                "warning: {} has other domains' signatures; keeping it alongside embedded {}",
                                sidecar.display(),
                                path.display()
                            );
                        }
                    }
                    written.push(path);
                    continue;
                }
            }
        }
        let sidecar = sidecar_path(&path);
        let digest = Sha256::digest(&data);
        let existing = if sidecar.exists() { Some(std::fs::read(&sidecar)?) } else { None };
        let lines = current_records(existing.as_deref(), &digest).unwrap_or_default();
        if lines.iter().any(|l| contains(l, &mine)) {
            continue;
        }
        let mut out: Vec<u8> = lines.iter().flat_map(|l| l.iter().copied().chain([b'\n'])).collect();
        out.extend_from_slice(sign_line(&digest, key, domain, selector, now, None, "detached")?.as_bytes());
        out.push(b'\n');
        std::fs::write(&sidecar, out)?;
        written.push(sidecar);
    }
    Ok(written)
}
