//! Safe Rust FFI bindings to Goodix Milan Algorithm Type 17 (Profile 12,
//! 64x80, Milan_v_3.01.09.11, LGPL-2.1-or-later via libgoodix521d-native.so)
//! plus factory OTP 256B GF5298 config builder, dynamic DAC controller, and
//! per-pixel silicon flat-field calibration.

use anyhow::{Result, bail};
use std::ffi::c_void;
use std::ptr;

pub const ENROLL_SAMPLES: usize = 24;
pub const PIXELS: usize = 64 * 80;
pub const TX45_DIFF_SCALE: f32 = 0.30;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct IdentifyOut {
    pub matched: i32,
    pub matched_index: i32,
    pub status: i32,
    pub decision: i32,
    pub study_action: i32,
    pub study_selected: i32,
    pub pre_rc: i32,
    pub pre_status: i32,
    pub quality: u8,
    pub coverage: u8,
    pub template_updated: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollStatus {
    Ok,
    LowQuality,
    LowCoverage,
    DuplicateArea,
    RetryPreproc,
    Completed,
    Error,
}

impl EnrollStatus {
    fn from_raw(v: i32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::LowQuality,
            2 => Self::LowCoverage,
            3 => Self::DuplicateArea,
            4 => Self::RetryPreproc,
            5 => Self::Completed,
            _ => Self::Error,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OtpConfig {
    pub cfg: [u8; 256],
    pub dac_h: [u16; 4],
    pub dac_l: [u16; 4],
    pub tcode: u16,
    pub valid: bool,
}

unsafe extern "C" {
    fn milan_build_config(
        otp64: *const u8,
        otp_len: usize,
        out_cfg256: *mut u8,
        out_dach: *mut u16,
        out_dacl: *mut u16,
        out_tcode: *mut u16,
        out_valid: *mut i32,
    ) -> i32;

    fn milan_ctx_new(tcode: u16, dach0: u16) -> *mut c_void;
    fn milan_ctx_free(ctx: *mut c_void);
    fn milan_set_base_frame(ctx: *mut c_void, pixels: *const u16, npix: usize) -> i32;
    fn milan_set_flatfield(
        ctx: *mut c_void,
        static_64x80: *const f32,
        npix: usize,
        scale: f32,
    ) -> i32;
    #[allow(dead_code)]
    fn milan_clear_flatfield(ctx: *mut c_void);
    #[cfg(test)]
    fn milan_dac_step(
        ctx: *mut c_void,
        pixels: *const u16,
        npix: usize,
        out_delta: *mut i32,
        out_mean: *mut u16,
    ) -> i32;
    #[cfg(test)]
    fn milan_dac_delta(ctx: *const c_void) -> i32;
    #[cfg(test)]
    fn milan_dac_reset(ctx: *mut c_void);
    fn milan_eval_frame(
        ctx: *mut c_void,
        pixels: *const u16,
        npix: usize,
        out_q: *mut u8,
        out_cov: *mut u8,
        out_pre_rc: *mut i32,
        out_pre_status: *mut i32,
        out_tag: *mut i32,
    ) -> i32;

    fn milan_enroll_new(target_samples: u32) -> *mut c_void;
    fn milan_enroll_free(en: *mut c_void);
    fn milan_enroll_add(
        en: *mut c_void,
        ctx: *mut c_void,
        pixels: *const u16,
        npix: usize,
        out_q: *mut u8,
        out_cov: *mut u8,
        out_ov: *mut u32,
        out_count: *mut u16,
        out_diag: *mut i32,
    ) -> i32;
    fn milan_enroll_pack(en: *mut c_void, out_buf: *mut *mut u8, out_len: *mut usize) -> i32;

    fn milan_identify(
        ctx: *mut c_void,
        pixels: *const u16,
        npix: usize,
        tpl_bufs: *const *const u8,
        tpl_lens: *const usize,
        num_tpls: usize,
        allow_study: i32,
        out: *mut IdentifyOut,
        out_updated_buf: *mut *mut u8,
        out_updated_len: *mut usize,
    ) -> i32;

    fn milan_template_valid(buf: *const u8, len: usize) -> i32;
    fn milan_free_buf(p: *mut u8);
}

pub fn build_otp_config(otp: &[u8]) -> OtpConfig {
    let mut cfg = [0u8; 256];
    let mut dac_h = [0u16; 4];
    let mut dac_l = [0u16; 4];
    let mut tcode = 0u16;
    let mut valid = 0i32;
    unsafe {
        milan_build_config(
            otp.as_ptr(),
            otp.len(),
            cfg.as_mut_ptr(),
            dac_h.as_mut_ptr(),
            dac_l.as_mut_ptr(),
            &mut tcode,
            &mut valid,
        );
    }
    OtpConfig {
        cfg,
        dac_h,
        dac_l,
        tcode,
        valid: valid != 0,
    }
}

pub fn template_valid(buf: &[u8]) -> bool {
    if buf.len() < 15 {
        return false;
    }
    unsafe { milan_template_valid(buf.as_ptr(), buf.len()) != 0 }
}

/// Transpose raw 80x64 sensor pixels into Milan Type-17 64x80 layout.
pub fn transpose_raw(raw: &[u16]) -> Vec<u16> {
    let mut out = vec![0u16; PIXELS];
    for (p, &v) in raw.iter().take(PIXELS).enumerate() {
        out[((p & 63) * 80) + (p >> 6)] = v.min(4095);
    }
    out
}

/// Compute the per-pixel silicon flat-field static map (mean (base - live) in
/// 64x80 layout) from a set of touch bursts, weighting each distinct touch
/// equally and skipping lifted/empty frames (`interior_diff_mean < 80`).
pub fn compute_flatfield_map(base_raw: &[u16], touch_bursts: &[Vec<Vec<u16>>]) -> Result<Vec<f32>> {
    if base_raw.len() != PIXELS {
        bail!("bad base frame length {}", base_raw.len());
    }
    let bg_t = transpose_raw(base_raw);
    let mut acc = vec![0.0f64; PIXELS];
    let mut used_touches = 0usize;

    for burst in touch_bursts {
        let mut t_acc = vec![0.0f64; PIXELS];
        let mut t_frames = 0usize;
        for f in burst {
            if f.len() != PIXELS {
                continue;
            }
            let lv_t = transpose_raw(f);
            let mut m_sum = 0.0f64;
            let mut m_cnt = 0usize;
            for y in 6..58 {
                for x in 6..74 {
                    let idx = y * 80 + x;
                    m_sum += bg_t[idx] as f64 - lv_t[idx] as f64;
                    m_cnt += 1;
                }
            }
            if m_sum / (m_cnt as f64) < 80.0 {
                continue;
            }
            for p in 0..PIXELS {
                t_acc[p] += bg_t[p] as f64 - lv_t[p] as f64;
            }
            t_frames += 1;
        }
        if t_frames == 0 {
            continue;
        }
        for p in 0..PIXELS {
            acc[p] += t_acc[p] / t_frames as f64;
        }
        used_touches += 1;
    }

    if used_touches < 4 {
        bail!(
            "need at least 4 valid touches for silicon flat-field calibration (got {used_touches})"
        );
    }
    Ok(acc
        .into_iter()
        .map(|v| (v / used_touches as f64) as f32)
        .collect())
}

pub struct MilanCtx {
    raw: *mut c_void,
    has_ff: bool,
}

impl MilanCtx {
    pub fn new(tcode: u16, dach0: u16) -> Result<Self> {
        let raw = unsafe { milan_ctx_new(tcode, dach0) };
        if raw.is_null() {
            bail!("milan_ctx_new failed");
        }
        Ok(Self { raw, has_ff: false })
    }

    pub fn has_flatfield(&self) -> bool {
        self.has_ff
    }

    pub fn set_base_frame(&mut self, pixels: &[u16]) -> Result<()> {
        if pixels.len() != PIXELS {
            bail!("bad base frame length {}", pixels.len());
        }
        let ok = unsafe { milan_set_base_frame(self.raw, pixels.as_ptr(), pixels.len()) };
        if ok == 0 {
            bail!("milan_set_base_frame failed");
        }
        Ok(())
    }

    pub fn set_flatfield(&mut self, static_64x80: &[f32], scale: f32) -> Result<()> {
        if static_64x80.len() != PIXELS {
            bail!("bad flat-field map length {}", static_64x80.len());
        }
        let ok = unsafe {
            milan_set_flatfield(self.raw, static_64x80.as_ptr(), static_64x80.len(), scale)
        };
        if ok == 0 {
            bail!("milan_set_flatfield rejected invalid map");
        }
        self.has_ff = true;
        Ok(())
    }

    #[cfg(test)]
    pub fn dac_step(&mut self, pixels: &[u16]) -> (bool, i32, u16) {
        let mut delta = 0i32;
        let mut mean = 0u16;
        let changed = unsafe {
            milan_dac_step(
                self.raw,
                pixels.as_ptr(),
                pixels.len(),
                &mut delta,
                &mut mean,
            )
        };
        (changed != 0, delta, mean)
    }

    #[cfg(test)]
    pub fn dac_delta(&self) -> i32 {
        unsafe { milan_dac_delta(self.raw) }
    }

    #[cfg(test)]
    pub fn dac_reset(&mut self) {
        unsafe { milan_dac_reset(self.raw) };
    }

    /// Returns Ok((ok, quality, coverage, pre_rc, pre_status, tag))
    pub fn eval_frame(&mut self, pixels: &[u16]) -> Result<(bool, u8, u8, i32, i32, i32)> {
        if pixels.len() != PIXELS {
            bail!("bad frame length {}", pixels.len());
        }
        let mut q = 0u8;
        let mut cov = 0u8;
        let mut pre_rc = 0i32;
        let mut pre_status = 0i32;
        let mut tag = 0i32;
        let ok = unsafe {
            milan_eval_frame(
                self.raw,
                pixels.as_ptr(),
                pixels.len(),
                &mut q,
                &mut cov,
                &mut pre_rc,
                &mut pre_status,
                &mut tag,
            )
        };
        Ok((ok != 0, q, cov, pre_rc, pre_status, tag))
    }

    pub fn identify(
        &mut self,
        pixels: &[u16],
        templates: &[&[u8]],
        allow_study: bool,
    ) -> Result<IdentifyOutcome> {
        if pixels.len() != PIXELS {
            bail!("bad frame length {}", pixels.len());
        }
        if templates.is_empty() {
            bail!("no templates");
        }
        let ptrs: Vec<*const u8> = templates.iter().map(|t| t.as_ptr()).collect();
        let lens: Vec<usize> = templates.iter().map(|t| t.len()).collect();
        let mut out = IdentifyOut::default();
        let mut upd_ptr: *mut u8 = ptr::null_mut();
        let mut upd_len: usize = 0;
        let rc = unsafe {
            milan_identify(
                self.raw,
                pixels.as_ptr(),
                pixels.len(),
                ptrs.as_ptr(),
                lens.as_ptr(),
                templates.len(),
                if allow_study { 1 } else { 0 },
                &mut out,
                &mut upd_ptr,
                &mut upd_len,
            )
        };
        let updated = if !upd_ptr.is_null() && upd_len > 0 {
            let v = unsafe { std::slice::from_raw_parts(upd_ptr, upd_len).to_vec() };
            unsafe { milan_free_buf(upd_ptr) };
            Some(v)
        } else {
            None
        };
        match rc {
            2 => Ok(IdentifyOutcome::Retry { out }),
            1 => Ok(IdentifyOutcome::Result {
                out,
                updated_template: updated,
            }),
            _ => bail!(
                "milan_identify error (pre_rc={} pre_status={})",
                out.pre_rc,
                out.pre_status
            ),
        }
    }
}

impl Drop for MilanCtx {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { milan_ctx_free(self.raw) };
        }
    }
}

pub enum IdentifyOutcome {
    Retry {
        out: IdentifyOut,
    },
    Result {
        out: IdentifyOut,
        updated_template: Option<Vec<u8>>,
    },
}

pub struct MilanEnroll {
    raw: *mut c_void,
}

impl MilanEnroll {
    pub fn new(target_samples: usize) -> Result<Self> {
        let raw = unsafe { milan_enroll_new(target_samples as u32) };
        if raw.is_null() {
            bail!("milan_enroll_new failed");
        }
        Ok(Self { raw })
    }

    pub fn add_frame(
        &mut self,
        ctx: &mut MilanCtx,
        pixels: &[u16],
    ) -> Result<(EnrollStatus, u8, u8, u32, u16, i32)> {
        if pixels.len() != PIXELS {
            bail!("bad frame length {}", pixels.len());
        }
        let mut q = 0u8;
        let mut cov = 0u8;
        let mut ov = 0u32;
        let mut cnt = 0u16;
        let mut diag = 0i32;
        let st = unsafe {
            milan_enroll_add(
                self.raw,
                ctx.raw,
                pixels.as_ptr(),
                pixels.len(),
                &mut q,
                &mut cov,
                &mut ov,
                &mut cnt,
                &mut diag,
            )
        };
        Ok((EnrollStatus::from_raw(st), q, cov, ov, cnt, diag))
    }

    pub fn finish_pack(self) -> Result<Vec<u8>> {
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        let ok = unsafe { milan_enroll_pack(self.raw, &mut ptr_out, &mut len_out) };
        if ok == 0 || ptr_out.is_null() || len_out == 0 {
            bail!("milan_enroll_pack failed");
        }
        let v = unsafe { std::slice::from_raw_parts(ptr_out, len_out).to_vec() };
        unsafe { milan_free_buf(ptr_out) };
        Ok(v)
    }
}

impl Drop for MilanEnroll {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { milan_enroll_free(self.raw) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_finger(seed: f32, dx: f32, dy: f32, rot_deg: f32) -> Vec<u16> {
        let rad = rot_deg.to_radians();
        let (ca, sa) = (rad.cos(), rad.sin());
        let mut out = vec![0u16; PIXELS];
        for y in 0..80 {
            for x in 0..64 {
                let cx = (x as f32 - 32.0) * ca - (y as f32 - 40.0) * sa + 32.0 + dx;
                let cy = (x as f32 - 32.0) * sa + (y as f32 - 40.0) * ca + 40.0 + dy;
                let r = (cx - 26.0 - seed * 7.0).hypot(cy - 34.0 + seed * 5.0) * 0.85;
                let w = (r
                    + (cx * (0.14 + seed * 0.09)).sin() * 1.9
                    + (cy * (0.11 - seed * 0.04)).cos() * 1.4)
                    .sin();
                let v = (2050.0 - 280.0 * w).clamp(200.0, 3600.0) as u16;
                out[y * 64 + x] = v;
            }
        }
        out
    }

    /// Synthetic Tx45-like frame with strong static silicon PRNU + bezel dome attenuation.
    fn synth_tx45_distorted(
        base: &[u16],
        seed: f32,
        dx: f32,
        dy: f32,
        rot_deg: f32,
        press_offset: f32,
    ) -> Vec<u16> {
        let rad = rot_deg.to_radians();
        let (ca, sa) = (rad.cos(), rad.sin());
        let mut out = vec![0u16; PIXELS];
        for r in 0..80 {
            for c in 0..64 {
                let cx = (c as f32 - 32.0) * ca - (r as f32 - 40.0) * sa + 32.0 + dx;
                let cy = (c as f32 - 32.0) * sa + (r as f32 - 40.0) * ca + 40.0 + dy;
                let rad_d = (cx - 26.0 - seed * 7.0).hypot(cy - 34.0 + seed * 5.0) * 0.85;
                let w = (rad_d
                    + (cx * (0.14 + seed * 0.09)).sin() * 1.9
                    + (cy * (0.11 - seed * 0.04)).cos() * 1.4)
                    .sin();
                // Dome attenuation along narrow 64-col axis + deterministic high-freq PRNU
                let ny = (c as f32 - 31.5) / 31.5;
                let nx = (r as f32 - 39.5) / 39.5;
                let dome = (1.0 - 0.55 * ny * ny - 0.25 * nx * nx).clamp(0.35, 1.0);
                let prnu = (((r * 73 + c * 137) % 19) as f32 - 9.0) * 14.0
                    + if (r & 1) == 0 { -18.0 } else { 18.0 };
                let diff = (460.0 + press_offset + 210.0 * w) * dome + prnu;
                out[r * 64 + c] = (base[r * 64 + c] as f32 - diff).clamp(200.0, 3700.0) as u16;
            }
        }
        out
    }

    #[test]
    fn milan17_genuine_matches_and_impostor_rejects() {
        let mut ctx = MilanCtx::new(0x80, 0x0a0).unwrap();
        let base = vec![2600u16; PIXELS];
        ctx.set_base_frame(&base).unwrap();

        let shifts = [
            (0.0, 0.0),
            (14.0, 0.0),
            (-14.0, 0.0),
            (0.0, 16.0),
            (0.0, -16.0),
            (12.0, 12.0),
            (-12.0, 12.0),
            (12.0, -12.0),
        ];
        let mut en = MilanEnroll::new(shifts.len()).unwrap();
        for (dx, dy) in shifts {
            let f = synth_finger(0.0, dx, dy, 0.0);
            let (st, q, cov, _, _, _) = en.add_frame(&mut ctx, &f).unwrap();
            assert!(
                matches!(st, EnrollStatus::Ok | EnrollStatus::Completed),
                "unexpected enroll status {st:?} q={q} cov={cov}"
            );
        }
        let tpl = en.finish_pack().unwrap();
        assert!(
            template_valid(&tpl),
            "exported Type-17 template must validate"
        );

        let probe = synth_finger(0.0, 2.5, -2.0, 15.0);
        match ctx.identify(&probe, &[&tpl], false).unwrap() {
            IdentifyOutcome::Result { out, .. } => {
                assert_eq!(
                    out.matched, 1,
                    "genuine shifted+rotated probe must match: {out:?}"
                );
                assert!(
                    out.decision > 0,
                    "expected positive decision, got {}",
                    out.decision
                );
            }
            IdentifyOutcome::Retry { out } => panic!("unexpected retry: {out:?}"),
        }

        let imp = synth_finger(3.7, 0.0, 0.0, 0.0);
        match ctx.identify(&imp, &[&tpl], false).unwrap() {
            IdentifyOutcome::Result { out, .. } => {
                assert_eq!(out.matched, 0, "impostor must not match: {out:?}");
            }
            IdentifyOutcome::Retry { .. } => {}
        }
    }

    #[test]
    fn flatfield_calibrates_tx45_prnu_dome_and_rejects_impostor() {
        let base = vec![2560u16; PIXELS];
        let shifts = [
            (0.0, 0.0),
            (12.0, 0.0),
            (-12.0, 0.0),
            (0.0, 14.0),
            (0.0, -14.0),
            (10.0, 10.0),
            (-10.0, 10.0),
            (10.0, -10.0),
            (-10.0, -10.0),
            (6.0, -6.0),
            (-6.0, 6.0),
            (16.0, 4.0),
        ];
        let bursts: Vec<Vec<Vec<u16>>> = shifts
            .iter()
            .enumerate()
            .map(|(i, &(dx, dy))| {
                vec![synth_tx45_distorted(
                    &base,
                    0.0,
                    dx,
                    dy,
                    0.0,
                    (i as f32 - 6.0) * 15.0,
                )]
            })
            .collect();
        let ff = compute_flatfield_map(&base, &bursts).unwrap();

        let mut ctx = MilanCtx::new(0x80, 0x0a0).unwrap();
        ctx.set_base_frame(&base).unwrap();
        ctx.set_flatfield(&ff, TX45_DIFF_SCALE).unwrap();
        assert!(ctx.has_flatfield());

        let mut en = MilanEnroll::new(shifts.len()).unwrap();
        for b in &bursts {
            let (st, q, cov, _, _, _) = en.add_frame(&mut ctx, &b[0]).unwrap();
            assert!(
                matches!(st, EnrollStatus::Ok | EnrollStatus::Completed),
                "unexpected flatfield enroll status {st:?} q={q} cov={cov}"
            );
        }
        let tpl = en.finish_pack().unwrap();
        assert!(template_valid(&tpl));

        // Genuine shifted + rotated + baseline drifted probe (+40 ADC!) must match
        let drifted_base = vec![2600u16; PIXELS];
        ctx.set_base_frame(&drifted_base).unwrap();
        let probe = synth_tx45_distorted(&base, 0.0, 3.0, -2.5, 12.0, -60.0);
        match ctx.identify(&probe, &[&tpl], false).unwrap() {
            IdentifyOutcome::Result { out, .. } => {
                assert_eq!(
                    out.matched, 1,
                    "genuine flatfield drifted probe must match: {out:?}"
                );
            }
            IdentifyOutcome::Retry { out } => panic!("unexpected retry: {out:?}"),
        }

        // Append-only adaptive study (flags=2) on a strong genuine match must
        // append a valid view (action=1) without ever accepting the impostor.
        match ctx.identify(&probe, &[&tpl], true).unwrap() {
            IdentifyOutcome::Result {
                out,
                updated_template,
            } => {
                assert_eq!(out.matched, 1);
                if let Some(upd) = updated_template {
                    assert_eq!(out.study_action, 1, "expected append-only study action=1");
                    assert!(template_valid(&upd), "studied template must validate");
                    assert!(
                        upd.len() > tpl.len(),
                        "append-only study should grow template"
                    );
                }
            }
            IdentifyOutcome::Retry { out } => panic!("unexpected retry: {out:?}"),
        }

        // Different finger with identical PRNU/dome must reject and never study
        let imp = synth_tx45_distorted(&base, 3.7, 0.0, 0.0, 0.0, 0.0);
        match ctx.identify(&imp, &[&tpl], true).unwrap() {
            IdentifyOutcome::Result {
                out,
                updated_template,
            } => {
                assert_eq!(
                    out.matched, 0,
                    "impostor with same PRNU/dome must not match: {out:?}"
                );
                assert!(
                    updated_template.is_none(),
                    "impostor must never trigger study"
                );
            }
            IdentifyOutcome::Retry { .. } => {}
        }
    }

    #[test]
    fn dac_adjust_polarity_and_reset() {
        let mut ctx = MilanCtx::new(0x80, 0x0a0).unwrap();
        let bright = vec![3500u16; PIXELS];
        let (changed, delta_hi, _) = ctx.dac_step(&bright);
        assert!(
            changed && delta_hi > 0,
            "expected positive DAC delta for high ADC, got {delta_hi}"
        );
        ctx.dac_reset();
        assert_eq!(ctx.dac_delta(), 0);

        let dark = vec![900u16; PIXELS];
        let (changed, delta_lo, _) = ctx.dac_step(&dark);
        assert!(
            changed && delta_lo < 0,
            "expected negative DAC delta for low ADC, got {delta_lo}"
        );
        ctx.dac_reset();
        assert_eq!(ctx.dac_delta(), 0);
    }
}
