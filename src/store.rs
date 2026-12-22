//! On-disk state (root-only 0700 dir, 0600 files):
//!   $G521D_STATE (default /var/lib/fprint/goodix521d):
//!     psk.bin                         32-byte private TLS pre-shared key
//!     milan_base_tx45.bin             "G521TX01" | u16[5120] empty-sensor Tx45+0x28 linear FPN
//!     milan_ff_tx45.bin               "G521FF01" | f32[5120] per-pixel silicon flat-field map (64x80)
//!     users/<user>/<finger>.gxtpl     CRC32-protected Milan Type-17 native template

use crate::milan::{self, PIXELS};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const FINGERS: [&str; 10] = [
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
];

pub fn state_dir() -> PathBuf {
    std::env::var_os("G521D_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/fprint/goodix521d".into())
}

pub fn key_path() -> PathBuf {
    state_dir().join("psk.bin")
}

pub fn base_path() -> PathBuf {
    state_dir().join("milan_base_tx45.bin")
}

pub fn flatfield_path() -> PathBuf {
    state_dir().join("milan_ff_tx45.bin")
}

fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('.')
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

pub fn user_dir(user: &str) -> Result<PathBuf> {
    if !valid_user(user) {
        bail!("invalid user name");
    }
    Ok(state_dir().join("users").join(user))
}

/// Atomic, durable write with mode 0600 (dirs 0700).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no parent dir")?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn key_read() -> Result<Option<[u8; 32]>> {
    match std::fs::read(key_path()) {
        Ok(d) if d.len() == 32 => Ok(Some(d.as_slice().try_into()?)),
        Ok(_) => bail!("{} is not a 32-byte key", key_path().display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", key_path().display())),
    }
}

pub fn load_key() -> Result<[u8; 32]> {
    key_read()?.with_context(|| {
        format!(
            "no sensor key at {}: pair the sensor first",
            key_path().display()
        )
    })
}

/// Create a random key durably (O_EXCL) before touching the device.
pub fn key_create() -> Result<[u8; 32]> {
    let mut psk = [0u8; 32];
    openssl::rand::rand_bytes(&mut psk)?;
    let p = key_path();
    let dir = p.parent().unwrap();
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)?;
    f.write_all(&psk)?;
    f.sync_all()?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(psk)
}

pub fn save_base_frame(pixels: &[u16]) -> Result<()> {
    if pixels.len() != PIXELS {
        bail!("bad base frame length");
    }
    let mut b = Vec::with_capacity(8 + PIXELS * 2);
    b.extend_from_slice(b"G521TX01");
    for &p in pixels {
        b.extend_from_slice(&p.to_le_bytes());
    }
    write_private(&base_path(), &b)
}

pub fn load_base_frame() -> Result<Vec<u16>> {
    let d = std::fs::read(base_path())?;
    if d.len() != 8 + PIXELS * 2 || &d[..8] != b"G521TX01" {
        bail!("invalid milan_base_tx45.bin");
    }
    Ok(d[8..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect())
}

pub fn save_flatfield_map(map: &[f32]) -> Result<()> {
    if map.len() != PIXELS {
        bail!("bad flat-field map length");
    }
    let mut b = Vec::with_capacity(8 + PIXELS * 4);
    b.extend_from_slice(b"G521FF01");
    for &v in map {
        b.extend_from_slice(&v.to_le_bytes());
    }
    write_private(&flatfield_path(), &b)
}

pub fn load_flatfield_map() -> Result<Vec<f32>> {
    let d = std::fs::read(flatfield_path())?;
    if d.len() != 8 + PIXELS * 4 || &d[..8] != b"G521FF01" {
        bail!("invalid milan_ff_tx45.bin");
    }
    Ok(d[8..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| f32::from_le_bytes(c))
        .collect())
}

pub fn save_milan_template(user: &str, finger: &str, blob: &[u8]) -> Result<()> {
    if !FINGERS.contains(&finger) {
        bail!("unknown finger name {finger}");
    }
    if !milan::template_valid(blob) {
        bail!("refusing to save invalid Milan Type-17 template");
    }
    write_private(&user_dir(user)?.join(format!("{finger}.gxtpl")), blob)
}

pub fn user_milan_templates(user: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let dir = user_dir(user)?;
    let mut out = Vec::new();
    for f in FINGERS {
        let p = dir.join(format!("{f}.gxtpl"));
        if p.exists() {
            let d = std::fs::read(&p)?;
            if milan::template_valid(&d) {
                out.push((f.to_string(), d));
            }
        }
    }
    Ok(out)
}

pub fn list_fingers(user: &str) -> Result<Vec<String>> {
    let dir = user_dir(user)?;
    Ok(FINGERS
        .iter()
        .filter(|f| dir.join(format!("{f}.gxtpl")).exists())
        .map(|s| s.to_string())
        .collect())
}

pub fn delete_fingers(user: &str, finger: Option<&str>) -> Result<()> {
    let dir = user_dir(user)?;
    for f in FINGERS {
        if finger.is_none_or(|x| x == f) {
            for ext in ["gxtpl", "mtpl", "tpl"] {
                let p = dir.join(format!("{f}.{ext}"));
                if p.exists() {
                    std::fs::remove_file(p)?;
                }
            }
        }
    }
    Ok(())
}
