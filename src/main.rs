mod daemon;
mod guide;
mod milan;
mod pair;
mod session;
mod store;
mod usb;

use anyhow::{Context, Result, bail};
use daemon::{BurstDecision, verify_press_streaming};
use session::Session;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use usb::{Usb, hex};

static CANCEL: AtomicBool = AtomicBool::new(false);

pub fn cancelled() -> bool {
    CANCEL.load(Ordering::Relaxed)
}

pub fn install_ctrlc() {
    let _ = ctrlc::set_handler(|| CANCEL.store(true, Ordering::Relaxed));
}

fn default_fw_path() -> &'static str {
    if std::path::Path::new(pair::FW_DEFAULT_PATH).exists() {
        pair::FW_DEFAULT_PATH
    } else {
        pair::FW_FALLBACK_PATH
    }
}

fn status() -> Result<()> {
    let (u, fw) = Usb::connect()?;
    let have = u.key_hash()?;
    println!("firmware : {fw}");
    println!("key hash : {}", hex(&have));
    if have == pair::sha256(&[0u8; 32]) {
        println!("state    : public all-zero key");
    } else if let Some(k) = store::key_read()? {
        if pair::sha256(&k) == have {
            println!("state    : PAIRED with {}", store::key_path().display());
        } else {
            println!(
                "state    : private key that does NOT match {}",
                store::key_path().display()
            );
        }
    } else {
        println!("state    : unknown (factory/Windows) key, no local key file");
    }
    match store::load_base_frame() {
        Ok(_) => println!(
            "fpn base : {} (cached empty-sensor Tx45+0x28 FPN)",
            store::base_path().display()
        ),
        Err(_) => println!("fpn base : auto-calibrated on startup (0 touches)"),
    }
    match store::load_flatfield_map() {
        Ok(_) => println!(
            "flatfield: {} (calibrated per-pixel silicon PRNU/dome)",
            store::flatfield_path().display()
        ),
        Err(_) => println!("flatfield: not yet calibrated (derived on first enrollment)"),
    }
    Ok(())
}

fn pair_cmd(fw_path: &str, yes: bool) -> Result<()> {
    let image = std::fs::read(fw_path).with_context(|| format!("read {fw_path}"))?;
    let (reframed, fw_version) = pair::fw_load(&image)?;
    println!("firmware image: {fw_version} OK (sha256 verified)");
    let psk = match store::key_read()? {
        Some(k) => {
            println!("key: existing {}", store::key_path().display());
            k
        }
        None => {
            let k = store::key_create()?;
            println!("key: generated {} (0600)", store::key_path().display());
            k
        }
    };
    let want = pair::sha256(&psk);
    let (mut u, mut fw) = Usb::connect()?;
    println!("sensor firmware: {fw}");
    let in_iap = fw == pair::FW_IAP;
    if !in_iap && !fw.starts_with("GFUSB_GM168SEC_APP_100") {
        bail!("unexpected firmware '{fw}': refusing to touch it");
    }
    if !in_iap && fw == fw_version && u.key_hash()? == want {
        println!("sensor already paired with this key: nothing to do");
        return Ok(());
    }
    if !yes {
        print!(
            "\nThis ERASES the sensor app, writes the new key in update mode and\n\
             flashes {fw_version} (~1 min). If interrupted, rerun to finish.\nType 'yes' to continue: "
        );
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() != "yes" {
            bail!("aborted, nothing written");
        }
    }
    if !in_iap {
        println!("[1/4] entering update mode (erase app)...");
        pair::enter_iap(&u)?;
        drop(u);
        (u, fw) = Usb::reconnect()?;
        if fw != pair::FW_IAP {
            bail!("expected {} after erase, got '{fw}'", pair::FW_IAP);
        }
    }
    println!("[2/4] writing key...");
    pair::write_key(&u, &psk)?;
    if u.key_hash()? != want {
        bail!("sensor reports a different key hash after write");
    }
    println!("[3/4] flashing {fw_version} ({} bytes)...", reframed.len());
    pair::flash(&u, &reframed, &psk)?;
    println!("[4/4] resetting and verifying...");
    pair::soft_reset(&u)?;
    drop(u);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let (u, fw) = Usb::reconnect()?;
    let have = u.key_hash()?;
    if fw != fw_version || have != want {
        bail!(
            "after reset: firmware '{fw}', key {}",
            if have == want { "ok" } else { "MISMATCH" }
        );
    }
    println!("PAIRED: {fw}, private key verified");
    Ok(())
}

fn corr_interior(a: &[u16], b: &[u16]) -> f64 {
    let (mut sa, mut sb, mut saa, mut sbb, mut sab, mut n) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    for r in 4..session::ROWS - 4 {
        for c in 4..session::COLS - 4 {
            let idx = r * session::COLS + c;
            let x = a[idx] as f64;
            let y = b[idx] as f64;
            sa += x;
            sb += y;
            saa += x * x;
            sbb += y * y;
            sab += x * y;
            n += 1.0;
        }
    }
    let cov = sab - sa * sb / n;
    let va = saa - sa * sa / n;
    let vb = sbb - sb * sb / n;
    if va > 1e-6 && vb > 1e-6 {
        cov / (va * vb).sqrt()
    } else {
        0.0
    }
}

/// Non-biometric live hardware check (keep finger OFF sensor): verifies
/// firmware 10034, private PSK, OTP-patched 256B config, TLS 1.2 PSK handshake,
/// mode comparison (Finger vs Clear vs Pr81), and 4-frame Tx45+0x28 empty FPN.
fn session_check() -> Result<()> {
    let mut s = Session::open(store::load_key()?)?;
    let t = std::time::Instant::now();
    s.start()?;
    println!("firmware  : {}", s.firmware);
    println!("chip_id   : 0x{:04x}", s.chip_id);
    println!("otp_valid : {} (tcode=0x{:x})", s.otp_valid, s.tcode);
    println!("finger_dac: {:03x?}", s.finger_dac);
    println!("clear_dac : {:03x?}", s.clear_dac);
    println!(
        "tls       : {} OK ({} ms)",
        s.tls_cipher,
        t.elapsed().as_millis()
    );

    let mut ref_frame: Option<Vec<u16>> = None;
    for &(label, mode, delta) in &[
        ("Finger+0x20", session::Mode::Finger, 0x20),
        ("Finger+0x28", session::Mode::Finger, 0x28),
        ("Finger+0x30", session::Mode::Finger, 0x30),
        ("Clear(0x01)", session::Mode::Clear, 0),
        ("Pr81 (0x81)", session::Mode::Pr81, 0),
    ] {
        let f = s.grab_with(mode, delta)?;
        let (m, sd, sat) = session::interior_stats(&f);
        let adm = session::admitted_ratio(&f);
        let r = ref_frame
            .as_ref()
            .map(|rf| corr_interior(rf, &f))
            .unwrap_or(1.0);
        if label == "Finger+0x28" {
            ref_frame = Some(f);
        }
        println!(
            "probe {label:11}: mean={m:6.1} std={sd:5.1} sat={sat:.3} adm={adm:.3} corr_vs_F28={r:+.3}"
        );
    }

    match s.capture_base_linear()? {
        Some((base, mode, delta, mean, std, rms)) => {
            store::save_base_frame(&base)?;
            println!(
                "linear_fpn: OK mode={mode:?} delta=0x{delta:02x} mean={mean:.1} spatial_std={std:.1} temporal_rms={rms:.2} ADC (saved)"
            );
        }
        None => {
            println!("linear_fpn: skipped (sensor not empty or no linear window)");
        }
    }
    Ok(())
}

fn enroll(user: &str, finger: &str) -> Result<()> {
    if !store::FINGERS.contains(&finger) {
        bail!("finger must be one of: {}", store::FINGERS.join(", "));
    }
    store::user_dir(user)?;
    install_ctrlc();
    let (mut s, mut ctx, base_frame, base_mean) =
        daemon::open_milan_session(true, &guide::ask_lift, &cancelled)?;
    guide::enroll_interactive(&mut s, &mut ctx, &base_frame, base_mean, user, finger)
}

fn verify(user: &str, tries: usize) -> Result<()> {
    install_ctrlc();
    let tpls = store::user_milan_templates(user)?;
    if tpls.is_empty() {
        bail!("{user} has no enrolled fingers");
    }
    let slices: Vec<&[u8]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let (mut s, mut ctx, _base_frame, base_mean) =
        daemon::open_milan_session(false, &guide::ask_lift, &cancelled)?;
    let mut k = 0usize;
    while k < tries {
        print!("  [{}/{tries}] touch sensor ... ", k + 1);
        let _ = std::io::stdout().flush();
        match verify_press_streaming(
            &mut s,
            &mut ctx,
            base_mean,
            &slices,
            k > 0,
            &cancelled,
            "cli-verify",
        )? {
            BurstDecision::Retry { valid, total, last } => {
                println!(
                    "retry ({valid}/{total} valid, q={} cov={}%)",
                    last.quality, last.coverage
                );
            }
            BurstDecision::Match {
                finger_idx,
                matches,
                total,
                best,
                ..
            } => {
                println!(
                    "MATCH (finger={} votes={matches}/{total} dec={} q={} cov={}%)",
                    tpls[finger_idx].0, best.decision, best.quality, best.coverage
                );
                k += 1;
            }
            BurstDecision::NoMatch {
                matches,
                total,
                best,
                ..
            } => {
                println!(
                    "NO MATCH (votes={matches}/{total} dec={} q={} cov={}%)",
                    best.decision, best.quality, best.coverage
                );
                k += 1;
            }
        }
    }
    Ok(())
}

const USAGE: &str = "goodix521d - Goodix 27c6:521d private-key TLS-PSK + Milan Type-17 driver (run as root)

  status                         sensor, key, FPN base and flat-field state
  session-check                  verify OTP config, TLS-PSK handshake, capture modes & Tx45 linear FPN
  pair [FIRMWARE.bin] [--yes]    pair sensor with a fresh private key (ERASES and reflashes app)
  setup USER FINGER1 [FINGER2]   guided: 0-touch Tx45 FPN + 24-touch enroll + 5+3 verify test
  enroll USER FINGER             enroll a finger (or use fprintd-enroll)
  verify USER [TRIES]            test verification with live 3/10 burst votes
  list USER | delete USER [FINGER]
  daemon                         fprintd-compatible D-Bus service (started by fprintd.service)

  finger names: left-thumb, left-index-finger, ... right-index-finger, right-little-finger
  state: $G521D_STATE or /var/lib/fprint/goodix521d";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        ["status"] => status(),
        ["session-check"] => session_check(),
        ["daemon"] => daemon::run(),
        ["pair"] => pair_cmd(default_fw_path(), false),
        ["pair", "--yes"] => pair_cmd(default_fw_path(), true),
        ["pair", fw] => pair_cmd(fw, false),
        ["pair", fw, "--yes"] => pair_cmd(fw, true),
        ["enroll", user, finger] => enroll(user, finger),
        ["setup", user, f1, f2] => guide::setup(user, &[f1, f2]),
        ["setup", user, f1] => guide::setup(user, &[f1]),
        ["verify", user] => verify(user, 5),
        ["verify", user, n] => verify(user, n.parse()?),
        ["list", user] => {
            println!("{}", store::list_fingers(user)?.join("\n"));
            Ok(())
        }
        ["delete", user] => store::delete_fingers(user, None),
        ["delete", user, f] => store::delete_fingers(user, Some(f)),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}
