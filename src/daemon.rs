//! fprintd-compatible D-Bus service (net.reactivated.Fprint) for Goodix 27c6:521d
//! backed by private-key TLS-PSK, Tx45 per-pixel silicon flat-field calibration,
//! and the clean-room Goodix Milan Type-17 engine.

use crate::milan::{self, EnrollStatus, IdentifyOut, IdentifyOutcome, MilanCtx, MilanEnroll};
use crate::session::Session;
use crate::store;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering, compiler_fence};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, interface};
use zbus::{ObjectPath, OwnedObjectPath, Variant};

const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
const ENROLL: &str = "net.reactivated.fprint.device.enroll";
const SET_USERNAME: &str = "net.reactivated.fprint.device.setusername";

pub const VERIFY_BURST_FRAMES: usize = 10;
pub const VERIFY_MATCHES_REQUIRED: usize = 3;

/// How long after a touch was consumed the next action still insists on a lift.
const LIFT_WINDOW: Duration = Duration::from_secs(10);

pub fn zeroize_u16(buf: &mut [u16]) {
    for v in buf {
        unsafe { std::ptr::write_volatile(v, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub struct SecretFrame(Vec<u16>);

impl SecretFrame {
    pub fn new(v: Vec<u16>) -> Self {
        Self(v)
    }

    pub fn as_slice(&self) -> &[u16] {
        &self.0
    }
}

impl std::fmt::Debug for SecretFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretFrame(<{} px redacted>)", self.0.len())
    }
}

impl Drop for SecretFrame {
    fn drop(&mut self) {
        zeroize_u16(&mut self.0);
    }
}

pub struct SecretBursts(pub Vec<Vec<Vec<u16>>>);

impl Drop for SecretBursts {
    fn drop(&mut self) {
        for burst in &mut self.0 {
            for frame in burst {
                zeroize_u16(frame);
            }
        }
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FpError {
    #[zbus(error)]
    ZBus(zbus::Error),
    ClaimDevice(String),
    AlreadyInUse(String),
    Internal(String),
    PermissionDenied(String),
    NoEnrolledPrints(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    NoSuchDevice(String),
    PrintsNotDeleted(String),
}

type FpResult<T> = std::result::Result<T, FpError>;

struct Action {
    cancel: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

struct Claim {
    sender: String,
    user: String,
}

#[derive(Default)]
struct State {
    claim: Option<Claim>,
    action: Option<Action>,
}

/// Remembers when a touch was last used up, so a finger still resting from one
/// action is never read as the deliberate touch of the next: PAM retries, the
/// verify that follows an enrollment, or an enrollment authorized by fingerprint.
/// It expires, so a finger resting from a power-button wake still verifies.
#[derive(Clone, Default)]
struct TouchGate(Arc<Mutex<Option<Instant>>>);

impl TouchGate {
    fn consumed(&self) {
        *self.0.lock().unwrap() = Some(Instant::now());
    }

    fn needs_lift(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .is_some_and(|t| t.elapsed() < LIFT_WINDOW)
    }
}

/// Counts enrollment touches that match a finger enrolled under another name,
/// holding a duplicate to the same vote count a verification needs.
struct DuplicateVotes(Vec<usize>);

impl DuplicateVotes {
    fn new(templates: usize) -> Self {
        Self(vec![0; templates])
    }

    fn vote(&mut self, idx: usize) -> bool {
        self.0[idx] += 1;
        self.0[idx] >= VERIFY_MATCHES_REQUIRED
    }
}

#[derive(Clone, Default)]
struct Shared {
    st: Arc<Mutex<State>>,
    gate: TouchGate,
}

fn user_of_uid(uid: u32) -> FpResult<String> {
    nix::unistd::User::from_uid(uid.into())
        .ok()
        .flatten()
        .map(|u| u.name)
        .ok_or_else(|| FpError::Internal(format!("no user for uid {uid}")))
}

fn uid_of_user(name: &str) -> FpResult<u32> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
        .ok_or_else(|| FpError::PermissionDenied(format!("unknown user {name}")))
}

async fn caller(conn: &Connection, hdr: &Header<'_>) -> FpResult<(String, u32)> {
    let sender = hdr
        .sender()
        .ok_or_else(|| FpError::Internal("no sender".into()))?
        .to_string();
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    let uid = dbus
        .get_connection_unix_user(
            zbus::names::BusName::try_from(sender.as_str())
                .map_err(|e| FpError::Internal(e.to_string()))?,
        )
        .await
        .map_err(|e| FpError::Internal(e.to_string()))?;
    Ok((sender, uid))
}

/// Another user's fingers need polkit's `setusername`, as in stock fprintd. It is
/// asked without a prompt, so only root and callers a rule names pass.
async fn resolve_user(
    conn: &Connection,
    sender: &str,
    username: &str,
    uid: u32,
) -> FpResult<String> {
    if username.is_empty() {
        return user_of_uid(uid);
    }
    if uid != 0
        && uid_of_user(username)? != uid
        && !polkit_allows(conn, sender, uid, SET_USERNAME, false).await
    {
        return Err(FpError::PermissionDenied(
            "not allowed to act for another user".into(),
        ));
    }
    Ok(username.to_string())
}

async fn polkit_allows(
    conn: &Connection,
    sender: &str,
    uid: u32,
    action: &str,
    may_prompt: bool,
) -> bool {
    if uid == 0 {
        return true;
    }
    let r: zbus::Result<(bool, bool, HashMap<String, String>)> = async {
        let p = zbus::Proxy::new(
            conn,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
        )
        .await?;
        let mut subj: HashMap<&str, Variant> = HashMap::new();
        subj.insert("name", Variant::from(sender));
        let details: HashMap<&str, &str> = HashMap::new();
        p.call(
            "CheckAuthorization",
            &(
                ("system-bus-name", subj),
                action,
                details,
                u32::from(may_prompt),
                "",
            ),
        )
        .await
    }
    .await;
    match r {
        Ok((authorized, _, _)) => authorized,
        Err(e) => {
            eprintln!("polkit: {e}");
            false
        }
    }
}

fn emit(conn: &Connection, signal: &str, body: &(impl serde::Serialize + zbus::DynamicType)) {
    if let Err(e) = zbus::block_on(conn.emit_signal(
        None::<zbus::names::BusName>,
        DEVICE_PATH,
        DEVICE_IFACE,
        signal,
        body,
    )) {
        eprintln!("emit {signal}: {e}");
    }
}

/// Open sensor and initialize Milan Type-17 context with a Tx45+0x28 empty
/// baseline and cached silicon flat-field map (if present).
/// Returns `(Session, MilanCtx, base_frame, base_mean)`.
/// If the sensor is currently empty, captures a fresh 4-frame Tx45+0x28 baseline
/// so temperature and suspend/resume drift never go stale. If a finger is already
/// resting on the sensor (first-touch verify), safely reuses the validated cache.
///
/// With `require_lift`, or with no cached baseline to fall back on, a resting
/// finger is waited out first: `on_lift` is called once to ask for it.
pub fn open_milan_session(
    require_lift: bool,
    on_lift: &dyn Fn(),
    cancel: &dyn Fn() -> bool,
) -> Result<(Session, MilanCtx, Vec<u16>, f64)> {
    let mut s = Session::open(store::load_key()?)?;
    s.start()?;
    let mut ctx = MilanCtx::new(s.tcode, s.finger_dac[0])?;

    let mut empty = s.is_empty()?;
    if !empty && (require_lift || load_cached_base().is_err()) {
        on_lift();
        s.wait_finger(false, cancel)?;
        empty = s.is_empty()?;
    }
    let (base, mean) = if empty {
        if let Some((b, _mode, _delta, m, _std, _rms)) = s.capture_base_linear()? {
            let _ = store::save_base_frame(&b);
            (b, m)
        } else {
            load_cached_base()?
        }
    } else {
        load_cached_base()?
    };

    ctx.set_base_frame(&base)?;
    if let Ok(ff) = store::load_flatfield_map()
        && let Err(e) = ctx.set_flatfield(&ff, milan::TX45_DIFF_SCALE)
    {
        eprintln!("ignoring invalid flat-field calibration map: {e}");
    }
    Ok((s, ctx, base, mean))
}

fn load_cached_base() -> Result<(Vec<u16>, f64)> {
    if let Ok(cached) = store::load_base_frame()
        && crate::session::base_frame_valid(&cached)
    {
        let (mean, _, _) = crate::session::interior_stats(&cached);
        return Ok((cached, mean));
    }
    anyhow::bail!("no valid Tx45 empty-sensor baseline (lift finger off power button and retry)")
}

fn recalibrate_after_lift(
    s: &mut Session,
    ctx: &mut MilanCtx,
    cancel: &dyn Fn() -> bool,
) -> Option<(Vec<u16>, f64)> {
    let _ = std::fs::remove_file(store::base_path());
    if s.wait_finger(false, cancel).is_err() {
        return None;
    }
    match s.capture_base_linear() {
        Ok(Some((base, mode, delta, mean, std, rms))) => {
            if ctx.set_base_frame(&base).is_ok() {
                let _ = store::save_base_frame(&base);
                eprintln!(
                    "recalibrated Tx45 baseline: mode={mode:?} delta=0x{delta:02x} mean={mean:.1} std={std:.1} rms={rms:.2}"
                );
                return Some((base, mean));
            }
            None
        }
        _ => None,
    }
}

#[derive(Debug)]
pub enum BurstDecision {
    Match {
        finger_idx: usize,
        matches: usize,
        valid: usize,
        total: usize,
        best: IdentifyOut,
        best_frame: Option<SecretFrame>,
    },
    NoMatch {
        matches: usize,
        valid: usize,
        total: usize,
        best: IdentifyOut,
    },
    Retry {
        valid: usize,
        total: usize,
        last: IdentifyOut,
    },
}

/// Stream up to `VERIFY_BURST_FRAMES` Tx45 frames on a single settled touch,
/// running stateless Type-17 identify (with study disabled) on each frame and
/// exiting immediately once `VERIFY_MATCHES_REQUIRED` (3) frames match the same
/// finger. Preserves the single highest-quality matching frame for optional
/// post-decision adaptive study.
pub fn verify_press_streaming(
    s: &mut Session,
    ctx: &mut MilanCtx,
    base_mean: f64,
    slices: &[&[u8]],
    wait_lift: bool,
    cancel: &dyn Fn() -> bool,
    log_tag: &str,
) -> Result<BurstDecision> {
    if wait_lift {
        s.wait_finger(false, cancel)?;
    }
    s.wait_finger(true, cancel)?;
    std::thread::sleep(Duration::from_millis(60));

    let mut matches_per_tpl = vec![0usize; slices.len()];
    let mut best_frame_per_tpl: Vec<Option<(u32, SecretFrame)>> =
        (0..slices.len()).map(|_| None).collect();
    let mut valid = 0usize;
    let mut captured = 0usize;
    let mut best_match_out = IdentifyOut::default();
    let mut best_nonmatch_out = IdentifyOut::default();
    let mut last_retry_out = IdentifyOut::default();

    for idx in 0..VERIFY_BURST_FRAMES {
        if cancel() {
            anyhow::bail!("cancelled");
        }
        let frame = SecretFrame::new(s.grab_with(crate::session::Mode::Finger, 0)?);
        let (mean, _, sat) = crate::session::interior_stats(frame.as_slice());
        if sat >= 0.25 || (base_mean - mean) < crate::session::TX45_CONTACT_DIFF_MIN {
            break;
        }
        captured += 1;
        match ctx.identify(frame.as_slice(), slices, false)? {
            IdentifyOutcome::Retry { out } => {
                last_retry_out = out;
                eprintln!(
                    "{log_tag}: frame {}/{} retry (mean={mean:.0} q={} cov={} st={} pre_rc={} pre_st=0x{:x})",
                    idx + 1,
                    VERIFY_BURST_FRAMES,
                    out.quality,
                    out.coverage,
                    out.status,
                    out.pre_rc,
                    out.pre_status
                );
            }
            IdentifyOutcome::Result { out, .. } => {
                valid += 1;
                let ok = out.matched != 0 && out.matched_index >= 0;
                eprintln!(
                    "{log_tag}: frame {}/{} {} (mean={mean:.0} dec={} st={} q={} cov={})",
                    idx + 1,
                    VERIFY_BURST_FRAMES,
                    if ok { "match" } else { "no-match" },
                    out.decision,
                    out.status,
                    out.quality,
                    out.coverage
                );
                if ok {
                    let ti = out.matched_index as usize;
                    matches_per_tpl[ti] += 1;
                    if out.decision > best_match_out.decision {
                        best_match_out = out;
                    }
                    if out.quality >= 25 && out.coverage >= 65 {
                        let rank = out.quality as u32 * 2 + out.coverage as u32;
                        let take = best_frame_per_tpl[ti]
                            .as_ref()
                            .is_none_or(|(r, _)| rank >= *r);
                        if take {
                            best_frame_per_tpl[ti] = Some((rank, frame));
                        }
                    }
                    if matches_per_tpl[ti] >= VERIFY_MATCHES_REQUIRED {
                        let best_frame = best_frame_per_tpl[ti].take().map(|(_, f)| f);
                        return Ok(BurstDecision::Match {
                            finger_idx: ti,
                            matches: matches_per_tpl[ti],
                            valid,
                            total: captured,
                            best: best_match_out,
                            best_frame,
                        });
                    }
                } else if best_nonmatch_out.decision == 0
                    || out.decision > best_nonmatch_out.decision
                {
                    best_nonmatch_out = out;
                }
            }
        }
    }

    let max_m = matches_per_tpl.into_iter().max().unwrap_or(0);
    if valid < VERIFY_MATCHES_REQUIRED {
        Ok(BurstDecision::Retry {
            valid,
            total: captured,
            last: last_retry_out,
        })
    } else {
        Ok(BurstDecision::NoMatch {
            matches: max_m,
            valid,
            total: captured,
            best: if max_m > 0 {
                best_match_out
            } else {
                best_nonmatch_out
            },
        })
    }
}

fn verify_worker(
    conn: Connection,
    user: String,
    finger: Option<String>,
    cancel: Arc<AtomicBool>,
    sender: String,
    gate: TouchGate,
) {
    let tpls = match store::user_milan_templates(&user) {
        Ok(t) => t
            .into_iter()
            .filter(|(f, _)| finger.as_ref().is_none_or(|x| x == f))
            .collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    if tpls.is_empty() {
        emit(&conn, "VerifyStatus", &("verify-no-match", true));
        return;
    }
    let alive = client_alive(&conn, sender);
    let cancelled = || cancel.load(Ordering::Relaxed) || !alive();
    let ask_lift = || emit(&conn, "VerifyStatus", &("verify-remove-and-retry", false));
    let (mut s, mut ctx, _base_frame, mut base_mean) =
        match open_milan_session(gate.needs_lift(), &ask_lift, &cancelled) {
            Ok(x) => x,
            Err(e) => {
                if !cancelled() {
                    eprintln!("verify: sensor: {e:#}");
                    emit(&conn, "VerifyStatus", &("verify-disconnected", true));
                }
                return;
            }
        };
    let slices: Vec<&[u8]> = tpls.iter().map(|t| t.1.as_slice()).collect();
    let mut retries = 0u32;
    loop {
        let tag = format!(
            "verify {user} (tx45 ff={} base={base_mean:.0})",
            ctx.has_flatfield()
        );
        match verify_press_streaming(
            &mut s,
            &mut ctx,
            base_mean,
            &slices,
            retries > 0,
            &cancelled,
            &tag,
        ) {
            Ok(BurstDecision::Retry { valid, total, last }) => {
                retries += 1;
                eprintln!(
                    "verify {user}: retry ({valid}/{total} valid frames, q={} cov={} st={} pre_rc={} pre_st=0x{:x})",
                    last.quality, last.coverage, last.status, last.pre_rc, last.pre_status
                );
                if matches!(last.pre_status, 0x29aa | 0x29bb) || matches!(last.pre_rc, -10 | -12) {
                    emit(&conn, "VerifyStatus", &("verify-retry-scan", false));
                    if let Some((_nb, nm)) = recalibrate_after_lift(&mut s, &mut ctx, &cancelled) {
                        base_mean = nm;
                    }
                } else if retries < 5 {
                    emit(&conn, "VerifyStatus", &("verify-retry-scan", false));
                }
                if retries >= 5 {
                    gate.consumed();
                    emit(&conn, "VerifyStatus", &("verify-no-match", true));
                    return;
                }
            }
            Ok(BurstDecision::Match {
                finger_idx,
                matches,
                valid,
                total,
                best,
                best_frame,
            }) => {
                let fname = tpls[finger_idx].0.as_str();
                eprintln!(
                    "verify {user}: match (finger={fname} votes={matches}/{total} valid={valid} dec={} q={} cov={})",
                    best.decision, best.quality, best.coverage
                );
                // Safe adaptive study: runs at most once per touch, strictly AFTER
                // an independent >=3-vote match, on the single best matching frame
                // (q>=25 && cov>=65), with atomic 0600 save only after validation.
                if ctx.has_flatfield()
                    && let Some(frame) = best_frame
                {
                    let single = [tpls[finger_idx].1.as_slice()];
                    match ctx.identify(frame.as_slice(), &single, true) {
                        Ok(IdentifyOutcome::Result {
                            out,
                            updated_template: Some(upd),
                        }) if out.matched != 0
                            && out.template_updated != 0
                            && milan::template_valid(&upd) =>
                        {
                            match store::save_milan_template(&user, fname, &upd) {
                                Ok(()) => eprintln!(
                                    "verify {user}: adaptive study updated {fname} ({} -> {} bytes, action={})",
                                    tpls[finger_idx].1.len(),
                                    upd.len(),
                                    out.study_action
                                ),
                                Err(e) => eprintln!("verify {user}: study save skipped: {e:#}"),
                            }
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!("verify {user}: study update skipped: {e:#}"),
                    }
                }
                gate.consumed();
                emit(&conn, "VerifyFingerMatched", &(fname,));
                emit(&conn, "VerifyStatus", &("verify-match", true));
                return;
            }
            Ok(BurstDecision::NoMatch {
                matches,
                valid,
                total,
                best,
            }) => {
                eprintln!(
                    "verify {user}: no match (votes={matches}/{total} valid={valid} dec={} q={} cov={})",
                    best.decision, best.quality, best.coverage
                );
                gate.consumed();
                emit(&conn, "VerifyStatus", &("verify-no-match", true));
                return;
            }
            Err(e) => {
                if !cancelled() {
                    eprintln!("verify: {e:#}");
                    emit(&conn, "VerifyStatus", &("verify-unknown-error", true));
                }
                return;
            }
        }
    }
}

fn enroll_worker(
    conn: Connection,
    user: String,
    finger: String,
    cancel: Arc<AtomicBool>,
    sender: String,
    gate: TouchGate,
) {
    let alive = client_alive(&conn, sender);
    let cancelled = || cancel.load(Ordering::Relaxed) || !alive();
    let ask_lift = || emit(&conn, "EnrollStatus", &("enroll-remove-and-retry", false));
    // Always from an empty sensor: the touch that authorized this enrollment may
    // be another finger, and must not become the first sample of this one.
    let (mut s, mut ctx, base_frame, mut base_mean) =
        match open_milan_session(true, &ask_lift, &cancelled) {
            Ok(x) => x,
            Err(e) => {
                if !cancelled() {
                    eprintln!("enroll: sensor: {e:#}");
                    emit(&conn, "EnrollStatus", &("enroll-disconnected", true));
                }
                return;
            }
        };
    let total = milan::ENROLL_SAMPLES;
    let mut en = match MilanEnroll::new(total) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("enroll init: {e:#}");
            emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
            return;
        }
    };
    let others: Vec<(String, Vec<u8>)> = store::user_milan_templates(&user)
        .unwrap_or_default()
        .into_iter()
        .filter(|(f, _)| *f != finger)
        .collect();
    let other_slices: Vec<&[u8]> = others.iter().map(|t| t.1.as_slice()).collect();
    let mut duplicate = DuplicateVotes::new(others.len());
    let mut first = true;

    // First-ever enrollment on an uncalibrated sensor: collect 24 clean Tx45 bursts
    // in RAM, derive & save the silicon flat-field map, then replay them into MilanEnroll
    // and scrub all raw bursts immediately.
    if !ctx.has_flatfield() {
        let mut bursts = SecretBursts(Vec::with_capacity(total));
        while bursts.0.len() < total {
            let burst = match s.capture_finger_burst(base_mean, 4, !first, &cancelled) {
                Ok(b) => b,
                Err(e) => {
                    if !cancelled() {
                        eprintln!("enroll: {e:#}");
                        emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
                    }
                    return;
                }
            };
            first = false;
            gate.consumed();
            bursts.0.push(burst);
            eprintln!(
                "enroll {user}/{finger}: flat-field pass {}/{total}",
                bursts.0.len()
            );
            if bursts.0.len() < total {
                emit(&conn, "EnrollStatus", &("enroll-stage-passed", false));
            }
        }
        let ff = match milan::compute_flatfield_map(&base_frame, &bursts.0) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("enroll flat-field compute: {e:#}");
                emit(&conn, "EnrollStatus", &("enroll-failed", true));
                return;
            }
        };
        if let Err(e) = ctx
            .set_flatfield(&ff, milan::TX45_DIFF_SCALE)
            .and_then(|()| store::save_flatfield_map(&ff))
        {
            eprintln!("enroll flat-field save: {e:#}");
            emit(&conn, "EnrollStatus", &("enroll-failed", true));
            return;
        }
        for b in &bursts.0 {
            let idx = Session::select_best_enroll_frame(&mut ctx, b);
            match en.add_frame(&mut ctx, &b[idx]) {
                Ok((EnrollStatus::Completed, q, cov, ov, cnt, _)) => {
                    drop(bursts);
                    eprintln!(
                        "enroll {user}/{finger}: completed {cnt} stages (q={q} cov={cov}% ov={ov}%)"
                    );
                    match en
                        .finish_pack()
                        .and_then(|blob| store::save_milan_template(&user, &finger, &blob))
                    {
                        Ok(()) => emit(&conn, "EnrollStatus", &("enroll-completed", true)),
                        Err(e) => {
                            eprintln!("enroll save: {e:#}");
                            emit(&conn, "EnrollStatus", &("enroll-failed", true));
                        }
                    }
                    return;
                }
                Ok((EnrollStatus::Ok, q, cov, ov, cnt, _)) => {
                    eprintln!(
                        "enroll {user}/{finger}: calibrated stage {cnt}/{total} (q={q} cov={cov}% ov={ov}%)"
                    );
                }
                Ok((st, q, cov, ov, cnt, _)) => {
                    eprintln!(
                        "enroll {user}/{finger}: skipped replay burst ({st:?} q={q} cov={cov}% ov={ov}% cnt={cnt})"
                    );
                }
                Err(e) => {
                    eprintln!("enroll {user}/{finger}: replay error: {e:#}");
                    emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
                    return;
                }
            }
        }
        drop(bursts);
        // Top up any remaining stages live with full calibrated feedback.
        emit(&conn, "EnrollStatus", &("enroll-retry-scan", false));
    }

    loop {
        let frame = match s.capture_finger(&mut ctx, base_mean, !first, &cancelled) {
            Ok(f) => SecretFrame::new(f),
            Err(e) => {
                if !cancelled() {
                    eprintln!("enroll: {e:#}");
                    emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
                }
                return;
            }
        };
        first = false;
        gate.consumed();
        let added = en.add_frame(&mut ctx, frame.as_slice());
        if !other_slices.is_empty()
            && matches!(added, Ok((EnrollStatus::Ok | EnrollStatus::Completed, ..)))
            && let Ok(IdentifyOutcome::Result { out, .. }) =
                ctx.identify(frame.as_slice(), &other_slices, false)
            && out.matched != 0
            && let Ok(idx) = usize::try_from(out.matched_index)
            && duplicate.vote(idx)
        {
            eprintln!(
                "enroll {user}/{finger}: already enrolled as {}",
                others[idx].0
            );
            emit(&conn, "EnrollStatus", &("enroll-duplicate", true));
            return;
        }
        match added {
            Ok((EnrollStatus::Ok, q, cov, ov, cnt, _)) => {
                eprintln!(
                    "enroll {user}/{finger}: stage {cnt}/{total} (q={q} cov={cov}% ov={ov}%)"
                );
                emit(&conn, "EnrollStatus", &("enroll-stage-passed", false));
            }
            Ok((EnrollStatus::Completed, q, cov, ov, cnt, _)) => {
                eprintln!(
                    "enroll {user}/{finger}: completed {cnt} stages (q={q} cov={cov}% ov={ov}%)"
                );
                match en
                    .finish_pack()
                    .and_then(|blob| store::save_milan_template(&user, &finger, &blob))
                {
                    Ok(()) => emit(&conn, "EnrollStatus", &("enroll-completed", true)),
                    Err(e) => {
                        eprintln!("enroll save: {e:#}");
                        emit(&conn, "EnrollStatus", &("enroll-failed", true));
                    }
                }
                return;
            }
            Ok((EnrollStatus::DuplicateArea, _, _, ov, _, _)) => {
                eprintln!(
                    "enroll {user}/{finger}: duplicate spot (ov={ov}%), shift finger slightly"
                );
                emit(&conn, "EnrollStatus", &("enroll-remove-and-retry", false));
            }
            Ok((EnrollStatus::LowCoverage, q, cov, _, _, _)) => {
                eprintln!("enroll {user}/{finger}: low coverage (q={q} cov={cov}%)");
                emit(
                    &conn,
                    "EnrollStatus",
                    &("enroll-finger-not-centered", false),
                );
            }
            Ok((EnrollStatus::LowQuality | EnrollStatus::RetryPreproc, q, cov, _, _, diag)) => {
                eprintln!("enroll {user}/{finger}: retry scan (q={q} cov={cov}% diag=0x{diag:x})");
                emit(&conn, "EnrollStatus", &("enroll-retry-scan", false));
                if matches!(diag, 0x29aa | 0x29bb | -10 | -12)
                    && let Some((_nb, nm)) = recalibrate_after_lift(&mut s, &mut ctx, &cancelled)
                {
                    base_mean = nm;
                }
            }
            Ok((EnrollStatus::Error, _, _, _, _, diag)) => {
                eprintln!("enroll {user}/{finger}: internal error (diag={diag})");
                emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
                return;
            }
            Err(e) => {
                eprintln!("enroll {user}/{finger}: error: {e:#}");
                emit(&conn, "EnrollStatus", &("enroll-unknown-error", true));
                return;
            }
        }
    }
}

fn client_alive(conn: &Connection, sender: String) -> impl Fn() -> bool {
    let proxy = zbus::block_on(zbus::fdo::DBusProxy::new(conn)).ok();
    let last = Mutex::new((Instant::now(), true));
    move || {
        let mut l = last.lock().unwrap();
        if l.0.elapsed() > Duration::from_secs(1) {
            let ok = match (&proxy, zbus::names::BusName::try_from(sender.as_str())) {
                (Some(p), Ok(n)) => zbus::block_on(p.name_has_owner(n)).unwrap_or(true),
                _ => true,
            };
            *l = (Instant::now(), ok);
        }
        l.1
    }
}

struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![ObjectPath::try_from(DEVICE_PATH).unwrap().into()]
    }
    fn get_default_device(&self) -> OwnedObjectPath {
        ObjectPath::try_from(DEVICE_PATH).unwrap().into()
    }
}

struct Device {
    sh: Shared,
}

impl Device {
    async fn reap(&self, conn: &Connection) {
        let sender = self
            .sh
            .st
            .lock()
            .unwrap()
            .claim
            .as_ref()
            .map(|c| c.sender.clone());
        if let Some(s) = sender {
            let gone = match zbus::fdo::DBusProxy::new(conn).await {
                Ok(p) => match zbus::names::BusName::try_from(s.as_str()) {
                    Ok(n) => !p.name_has_owner(n).await.unwrap_or(true),
                    Err(_) => false,
                },
                Err(_) => false,
            };
            if gone {
                eprintln!("dropping stale claim of {s}");
                self.stop_action().await;
                // Another client may have claimed the device during the wait.
                let mut st = self.sh.st.lock().unwrap();
                if st.claim.as_ref().is_some_and(|c| c.sender == s) {
                    st.claim = None;
                }
            }
        }
    }

    fn check_claimed(&self, sender: &str) -> FpResult<String> {
        let st = self.sh.st.lock().unwrap();
        match &st.claim {
            None => Err(FpError::ClaimDevice(
                "Device was not claimed before use".into(),
            )),
            Some(c) if c.sender != sender => Err(FpError::AlreadyInUse(
                "Device already in use by another user".into(),
            )),
            Some(c) => Ok(c.user.clone()),
        }
    }

    /// Cancels the running action and waits for it to let go of the sensor. The
    /// join runs off the D-Bus executor, which the worker may itself be waiting
    /// on for a reply.
    async fn stop_action(&self) {
        let a = self.sh.st.lock().unwrap().action.take();
        if let Some(a) = a {
            a.cancel.store(true, Ordering::Relaxed);
            let _ = blocking::unblock(move || a.thread.join()).await;
        }
    }

    fn busy(&self) -> bool {
        let mut st = self.sh.st.lock().unwrap();
        if st.action.as_ref().is_some_and(|a| a.thread.is_finished()) {
            st.action = None;
        }
        st.action.is_some()
    }

    fn start(&self, f: impl FnOnce(Arc<AtomicBool>) + Send + 'static) {
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let thread = std::thread::spawn(move || f(c2));
        self.sh.st.lock().unwrap().action = Some(Action { cancel, thread });
    }
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<Vec<String>, FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(conn, &sender, username, uid).await?;
        let f = store::list_fingers(&user).map_err(|e| FpError::Internal(e.to_string()))?;
        if f.is_empty() {
            return Err(FpError::NoEnrolledPrints(
                "Failed to discover prints".into(),
            ));
        }
        Ok(f)
    }

    async fn delete_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(conn, &sender, username, uid).await?;
        if !polkit_allows(conn, &sender, uid, ENROLL, true).await {
            return Err(FpError::PermissionDenied(format!(
                "Not Authorized: {ENROLL}"
            )));
        }
        store::delete_fingers(&user, None).map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn delete_enrolled_fingers2(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !polkit_allows(conn, &sender, uid, ENROLL, true).await {
            return Err(FpError::PermissionDenied(format!(
                "Not Authorized: {ENROLL}"
            )));
        }
        store::delete_fingers(&user, None).map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn delete_enrolled_finger(
        &self,
        finger_name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !store::FINGERS.contains(&finger_name) {
            return Err(FpError::InvalidFingername("Invalid finger name".into()));
        }
        if !polkit_allows(conn, &sender, uid, ENROLL, true).await {
            return Err(FpError::PermissionDenied(format!(
                "Not Authorized: {ENROLL}"
            )));
        }
        store::delete_fingers(&user, Some(finger_name))
            .map_err(|e| FpError::PrintsNotDeleted(e.to_string()))
    }

    async fn claim(
        &self,
        username: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = resolve_user(conn, &sender, username, uid).await?;
        self.reap(conn).await;
        let mut st = self.sh.st.lock().unwrap();
        if st.claim.is_some() {
            return Err(FpError::AlreadyInUse("Device was already claimed".into()));
        }
        st.claim = Some(Claim { sender, user });
        Ok(())
    }

    async fn release(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        self.stop_action().await;
        self.sh.st.lock().unwrap().claim = None;
        Ok(())
    }

    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(signal_emitter)] em: SignalEmitter<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if self.busy() {
            return Err(FpError::AlreadyInUse("Action already in progress".into()));
        }
        let finger = if finger_name.is_empty() || finger_name == "any" {
            None
        } else {
            Some(finger_name.to_string())
        };
        let have = store::list_fingers(&user).map_err(|e| FpError::Internal(e.to_string()))?;
        let have: Vec<String> = have
            .into_iter()
            .filter(|f| finger.as_ref().is_none_or(|x| x == f))
            .collect();
        if have.is_empty() {
            return Err(FpError::NoEnrolledPrints("No fingerprints enrolled".into()));
        }
        let selected = if have.len() == 1 {
            have[0].clone()
        } else {
            "any".to_string()
        };
        let bconn = conn.clone();
        let gate = self.sh.gate.clone();
        self.start(move |cancel| verify_worker(bconn, user, finger, cancel, sender, gate));
        Device::verify_finger_selected(&em, &selected).await?;
        Ok(())
    }

    async fn verify_stop(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        self.stop_action().await;
        Ok(())
    }

    async fn enroll_start(
        &self,
        finger_name: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, uid) = caller(conn, &hdr).await?;
        let user = self.check_claimed(&sender)?;
        if !store::FINGERS.contains(&finger_name) {
            return Err(FpError::InvalidFingername("Invalid finger name".into()));
        }
        if !polkit_allows(conn, &sender, uid, ENROLL, true).await {
            return Err(FpError::PermissionDenied(format!(
                "Not Authorized: {ENROLL}"
            )));
        }
        if self.busy() {
            return Err(FpError::AlreadyInUse("Action already in progress".into()));
        }
        let finger = finger_name.to_string();
        let bconn = conn.clone();
        let gate = self.sh.gate.clone();
        self.start(move |cancel| enroll_worker(bconn, user, finger, cancel, sender, gate));
        Ok(())
    }

    async fn enroll_stop(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] hdr: Header<'_>,
    ) -> std::result::Result<(), FpError> {
        let (sender, _) = caller(conn, &hdr).await?;
        self.check_claimed(&sender)?;
        self.stop_action().await;
        Ok(())
    }

    #[zbus(signal)]
    async fn verify_finger_selected(em: &SignalEmitter<'_>, finger_name: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_finger_matched(em: &SignalEmitter<'_>, finger_name: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(em: &SignalEmitter<'_>, result: &str, done: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn enroll_status(em: &SignalEmitter<'_>, result: &str, done: bool) -> zbus::Result<()>;

    #[zbus(property, name = "name")]
    fn name(&self) -> String {
        "Goodix 27c6:521d (goodix521d-milan17)".into()
    }

    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        milan::ENROLL_SAMPLES as i32
    }

    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> String {
        "press".into()
    }

    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }

    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        self.sh
            .st
            .lock()
            .unwrap()
            .action
            .as_ref()
            .is_some_and(|a| !a.thread.is_finished())
    }
}

pub fn run() -> Result<()> {
    zbus::block_on(async {
        let sh = Shared::default();
        let builder = if std::env::var_os("G521D_SESSION_BUS").is_some() {
            zbus::connection::Builder::session()
        } else {
            zbus::connection::Builder::system()
        };
        let _conn = builder
            .name(BUS_NAME)
            .serve_at(MANAGER_PATH, Manager)
            .serve_at(DEVICE_PATH, Device { sh })
            .build()
            .await?;
        eprintln!(
            "goodix521d-milan17: serving {BUS_NAME} (state {})",
            store::state_dir().display()
        );
        std::future::pending::<()>().await;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_gate_asks_for_a_lift_only_right_after_a_touch() {
        let gate = TouchGate::default();
        assert!(!gate.needs_lift());
        gate.consumed();
        assert!(gate.needs_lift());
        *gate.0.lock().unwrap() = Instant::now().checked_sub(LIFT_WINDOW);
        assert!(!gate.needs_lift());
    }

    #[test]
    fn duplicate_needs_three_touches_on_the_same_finger() {
        let mut votes = DuplicateVotes::new(2);
        assert!(!votes.vote(0));
        assert!(!votes.vote(1));
        assert!(!votes.vote(0));
        assert!(!votes.vote(1));
        assert!(votes.vote(0));
    }
}
