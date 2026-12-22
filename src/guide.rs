//! Guided terminal enrollment and verification using Goodix Milan Algorithm Type 17
//! in Tx45 capture mode (`0x45`, OTP `finger_dac`, `reg 0x022c=0x0305`) with
//! per-pixel silicon flat-field and bezel-dome gain calibration:
//! - Automatic zero-touch empty-sensor Tx45+0x28 baseline calibration
//! - 24 fast overlapping touches of one finger (12 natural + 8 gentle rolls + 4 relaxed)
//! - 5 genuine + 3 impostor streaming verification test (early exit at 3/10 votes)

use crate::daemon::{
    BurstDecision, SecretBursts, SecretFrame, open_milan_session, verify_press_streaming,
};
use crate::milan::{self, EnrollStatus, MilanCtx, MilanEnroll};
use crate::session::Session;
use crate::store;
use anyhow::{Result, bail};
use std::io::Write;
use std::time::Duration;

fn finger_label(name: &str) -> &'static str {
    match name {
        "left-thumb" => "LEFT THUMB",
        "left-index-finger" => "LEFT INDEX FINGER",
        "left-middle-finger" => "LEFT MIDDLE FINGER",
        "left-ring-finger" => "LEFT RING FINGER",
        "left-little-finger" => "LEFT LITTLE FINGER",
        "right-thumb" => "RIGHT THUMB",
        "right-index-finger" => "RIGHT INDEX FINGER",
        "right-middle-finger" => "RIGHT MIDDLE FINGER",
        "right-ring-finger" => "RIGHT RING FINGER",
        "right-little-finger" => "RIGHT LITTLE FINGER",
        _ => "FINGER",
    }
}

pub fn ask_lift() {
    println!("Lift your finger off the power button...");
}

const ENROLL_HINTS: [&str; 24] = [
    "natural center press",
    "natural press (lift fully, press normally)",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural press",
    "natural spot — slight nudge UP",
    "natural spot — slight nudge DOWN",
    "natural spot — slight nudge LEFT",
    "natural spot — slight nudge RIGHT",
    "natural spot — slight roll UP-LEFT",
    "natural spot — slight roll UP-RIGHT",
    "natural spot — slight tilt LEFT",
    "natural spot — slight tilt RIGHT",
    "relaxed natural press",
    "relaxed natural press",
    "relaxed natural press",
    "relaxed natural press",
];

/// Interactive terminal enrollment for one finger, transparently handling
/// 2-pass RAM silicon flat-field calibration on a brand-new uncalibrated sensor.
pub fn enroll_interactive(
    s: &mut Session,
    ctx: &mut MilanCtx,
    base_frame: &[u16],
    base_mean: f64,
    user: &str,
    finger: &str,
) -> Result<()> {
    let name = finger_label(finger);
    let total = milan::ENROLL_SAMPLES;
    println!("\nEnrolling {name} ({total} quick touches on power button):");
    println!("  Press naturally (as if unlocking); shift only ~0.5mm when asked.");

    let mut en = MilanEnroll::new(total)?;
    let mut count = 0usize;
    let mut linked = 0usize;
    let mut first = true;

    if !ctx.has_flatfield() {
        println!(
            "  First-time sensor calibration: computing per-pixel silicon flat-field in RAM..."
        );
        let mut bursts = SecretBursts(Vec::with_capacity(total));
        while bursts.0.len() < total {
            let i = bursts.0.len();
            let hint = ENROLL_HINTS[i % ENROLL_HINTS.len()];
            print!("  [{:>2}/{total}] Touch {name} ({hint}) ... ", i + 1);
            let _ = std::io::stdout().flush();
            let b = s.capture_finger_burst(base_mean, 4, !first, &crate::cancelled)?;
            first = false;
            let (raw_mean, _, _) = crate::session::interior_stats(&b[0]);
            println!("captured ({} frames, mean={raw_mean:.0}) — lift", b.len());
            bursts.0.push(b);
            std::thread::sleep(Duration::from_millis(120));
        }

        let ff = milan::compute_flatfield_map(base_frame, &bursts.0)?;
        ctx.set_flatfield(&ff, milan::TX45_DIFF_SCALE)?;
        store::save_flatfield_map(&ff)?;
        println!(
            "  Saved silicon flat-field calibration ({}).",
            store::flatfield_path().display()
        );

        let mut completed = false;
        for b in &bursts.0 {
            let idx = Session::select_best_enroll_frame(ctx, b);
            match en.add_frame(ctx, &b[idx])? {
                (EnrollStatus::Ok, _, _, ov, cnt, _) => {
                    count = cnt as usize;
                    if ov > 0 {
                        linked += 1;
                    }
                }
                (EnrollStatus::Completed, _, _, ov, cnt, _) => {
                    count = cnt as usize;
                    if ov > 0 {
                        linked += 1;
                    }
                    completed = true;
                    break;
                }
                _ => {}
            }
        }
        drop(bursts);
        println!("  Calibrated enrollment accepted {count}/{total} captures (linked={linked}).");
        if completed {
            let blob = en.finish_pack()?;
            store::save_milan_template(user, finger, &blob)?;
            println!(
                "Saved {name} for {user} ({} bytes, linked={linked}/{}).",
                blob.len(),
                total - 1
            );
            return Ok(());
        }
        println!("  Capturing {} remaining touch(es)...", total - count);
    }

    while count < total {
        let hint = ENROLL_HINTS[count % ENROLL_HINTS.len()];
        print!("  [{:>2}/{total}] Touch {name} ({hint}) ... ", count + 1);
        let _ = std::io::stdout().flush();
        let frame =
            SecretFrame::new(s.capture_finger(ctx, base_mean, !first, &crate::cancelled)?);
        let (raw_mean, _, raw_sat) = crate::session::interior_stats(frame.as_slice());
        first = false;
        match en.add_frame(ctx, frame.as_slice())? {
            (EnrollStatus::Ok, q, cov, ov, cnt, _) => {
                count = cnt as usize;
                if ov > 0 {
                    linked += 1;
                }
                println!(
                    "ok [{count}/{total}] (q={q} cov={cov}% ov={ov}% linked={linked} mean={raw_mean:.0}) — lift"
                );
                std::thread::sleep(Duration::from_millis(120));
            }
            (EnrollStatus::Completed, q, cov, ov, cnt, _) => {
                count = cnt as usize;
                if ov > 0 {
                    linked += 1;
                }
                println!(
                    "ok [{count}/{total}] (q={q} cov={cov}% ov={ov}% linked={linked} mean={raw_mean:.0})"
                );
                break;
            }
            (EnrollStatus::DuplicateArea, _, _, ov, _, _) => {
                println!("retry (too close to previous spot, ov={ov}% — wiggle ~0.5mm)");
            }
            (EnrollStatus::LowCoverage, q, cov, _, _, _) => {
                println!(
                    "retry (cover sensor cleanly: q={q} cov={cov}% mean={raw_mean:.0} sat={raw_sat:.2})"
                );
            }
            (EnrollStatus::LowQuality | EnrollStatus::RetryPreproc, q, cov, _, _, diag) => {
                println!(
                    "retry (press steadily: q={q} cov={cov}% diag=0x{diag:x} mean={raw_mean:.0} sat={raw_sat:.2})"
                );
            }
            (EnrollStatus::Error, _, _, _, _, diag) => {
                bail!("enrollment internal error (diag={diag})")
            }
        }
    }

    let blob = en.finish_pack()?;
    store::save_milan_template(user, finger, &blob)?;
    println!(
        "Saved {name} for {user} ({} bytes, linked={linked}/{}).",
        blob.len(),
        total - 1
    );
    Ok(())
}

pub fn setup(user: &str, fingers: &[&str]) -> Result<()> {
    for f in fingers {
        if !store::FINGERS.contains(f) {
            bail!("finger name must be one of: {}", store::FINGERS.join(", "));
        }
    }
    store::user_dir(user)?;
    crate::install_ctrlc();

    println!("Initializing sensor (keep finger off power button for 0.5s)...");
    let (mut s, mut ctx, base_frame, base_mean) =
        open_milan_session(true, &ask_lift, &crate::cancelled)?;
    println!(
        "Ready: {} | Milan Type-17 (Tx45 flat-field={}) | OTP valid={} | base={base_mean:.1} | TLS={}",
        s.firmware,
        ctx.has_flatfield(),
        s.otp_valid,
        s.tls_cipher
    );

    for &f in fingers {
        enroll_interactive(&mut s, &mut ctx, &base_frame, base_mean, user, f)?;
    }

    // 5-touch genuine + 3-touch impostor verification test (study disabled)
    let tpls = store::user_milan_templates(user)?;
    let slices: Vec<&[u8]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let name = finger_label(fingers[0]);
    println!("\nVerify test — 5 touches of {name} (3 natural + 2 slightly shifted):");
    let mut matched_n = 0usize;
    let mut k = 0usize;
    while k < 5 {
        print!("  [genuine {}/5] Touch {name} ... ", k + 1);
        let _ = std::io::stdout().flush();
        match verify_press_streaming(
            &mut s,
            &mut ctx,
            base_mean,
            &slices,
            true,
            &crate::cancelled,
            "setup-verify",
        )? {
            BurstDecision::Retry { valid, total, last } => {
                println!(
                    "retry (quick tap {valid}/{total} valid, q={} cov={}%)",
                    last.quality, last.coverage
                );
            }
            BurstDecision::Match {
                matches,
                total,
                best,
                ..
            } => {
                matched_n += 1;
                println!(
                    "MATCH (votes={matches}/{total} dec={} q={} cov={}%)",
                    best.decision, best.quality, best.coverage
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

    println!("\nImpostor check — 3 touches with DIFFERENT (unenrolled) fingers:");
    let mut false_accepts = 0usize;
    let mut ik = 0usize;
    while ik < 3 {
        print!("  [impostor {}/3] Touch DIFFERENT finger ... ", ik + 1);
        let _ = std::io::stdout().flush();
        match verify_press_streaming(
            &mut s,
            &mut ctx,
            base_mean,
            &slices,
            true,
            &crate::cancelled,
            "setup-impostor",
        )? {
            BurstDecision::Retry { valid, total, last } => {
                println!(
                    "retry (quick tap {valid}/{total} valid, q={} cov={}%)",
                    last.quality, last.coverage
                );
            }
            BurstDecision::Match {
                matches,
                total,
                best,
                ..
            } => {
                false_accepts += 1;
                println!(
                    "FALSE ACCEPT! (votes={matches}/{total} dec={} q={} cov={}%)",
                    best.decision, best.quality, best.coverage
                );
                ik += 1;
            }
            BurstDecision::NoMatch {
                matches,
                total,
                best,
                ..
            } => {
                println!(
                    "REJECTED OK (votes={matches}/{total} dec={} q={} cov={}%)",
                    best.decision, best.quality, best.coverage
                );
                ik += 1;
            }
        }
    }
    println!("\nSummary: genuine={matched_n}/5, impostor false-accepts={false_accepts}/3.");
    Ok(())
}
