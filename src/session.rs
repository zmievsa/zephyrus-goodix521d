//! Capture session: OTP-patched sensor setup, private-key TLS 1.2 PSK channel,
//! zero-touch empty-sensor linear FPN calibration, and dynamic-DAC burst capture.

use crate::milan::{self, MilanCtx};
use crate::usb::{self, Usb, hex};
use anyhow::{Context, Result, bail};
use openssl::ssl::{
    ErrorCode, HandshakeError, MidHandshakeSslStream, Ssl, SslContext, SslMethod, SslOptions,
    SslStream, SslVersion,
};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

pub const COLS: usize = 64;
pub const ROWS: usize = 80;
pub const PIXELS: usize = COLS * ROWS;
const RAW_BYTES: usize = PIXELS * 3 / 2; // 7680
const PLAIN_BYTES: usize = RAW_BYTES + 4;
pub const PIXEL_MAX: u16 = 4095;
const IMAGE_TIMEOUT: Duration = Duration::from_secs(3);

const FDT_BASE: [u8; 16] = [
    0x8d, 0x8d, 0x86, 0x86, 0x97, 0x97, 0x8f, 0x8f, 0x9b, 0x9b, 0x92, 0x92, 0x96, 0x96, 0x8c, 0x8c,
];
const DEFAULT_CLEAR_DAC: [u16; 4] = [0x0127, 0x0121, 0x0127, 0x0123];
const DEFAULT_FINGER_DAC: [u16; 4] = [0x00a7, 0x00a1, 0x00a7, 0x00a3];

pub const TX45_BASE_DAC_DELTA: i32 = 0x28;
pub const TX45_CONTACT_DIFF_MIN: f64 = 80.0;

pub type BaseCapture = (Vec<u16>, f64, f64, f64);
pub type LinearBaseCapture = (Vec<u16>, Mode, i32, f64, f64, f64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Finger,
    Clear,
    Pr81,
}

fn clamp_dac(v: i32) -> u16 {
    v.clamp(0, 0x1ff) as u16
}

fn pack_dac_le(d: [u16; 4]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (i, &v) in d.iter().enumerate() {
        let le = v.to_le_bytes();
        out[i * 2] = le[0];
        out[i * 2 + 1] = le[1];
    }
    out
}

/// In-memory transport for the TLS server: device bytes in, server bytes out.
#[derive(Default, Debug)]
struct Mem {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
}

impl Read for Mem {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.inbound.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.inbound.len());
        for (i, b) in self.inbound.drain(..n).enumerate() {
            buf[i] = b;
        }
        Ok(n)
    }
}

impl Write for Mem {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Session {
    pub usb: Usb,
    pub firmware: String,
    pub chip_id: u16,
    pub otp_valid: bool,
    pub tcode: u16,
    pub clear_dac: [u16; 4],
    pub finger_dac: [u16; 4],
    pub tls_cipher: String,
    tls: Option<SslStream<Mem>>,
    psk: [u8; 32],
}

impl Drop for Session {
    fn drop(&mut self) {
        for b in &mut self.psk {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn build_tls_server_ctx(psk: [u8; 32]) -> Result<SslContext> {
    let mut b = SslContext::builder(SslMethod::tls_server())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    b.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    b.set_cipher_list("PSK-AES128-CBC-SHA256")?;
    b.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
    b.set_psk_server_callback(move |_ssl, _identity, out| {
        if out.len() < 32 {
            return Ok(0);
        }
        out[..32].copy_from_slice(&psk);
        Ok(32)
    });
    Ok(b.build())
}

impl Session {
    /// Connect and check firmware and that the sensor holds `psk`.
    pub fn open(psk: [u8; 32]) -> Result<Self> {
        let (usb, firmware) = Usb::connect()?;
        if firmware != crate::pair::FW_TARGET {
            bail!(
                "unsupported firmware '{firmware}' (need {})",
                crate::pair::FW_TARGET
            );
        }
        if usb.key_hash()? != crate::pair::sha256(&psk) {
            bail!("sensor key does not match the stored key (re-pair the sensor)");
        }
        Ok(Session {
            usb,
            firmware,
            chip_id: 0,
            otp_valid: false,
            tcode: 0x50,
            clear_dac: DEFAULT_CLEAR_DAC,
            finger_dac: DEFAULT_FINGER_DAC,
            tls_cipher: String::new(),
            tls: None,
            psk,
        })
    }

    fn tls_flush(&mut self) -> Result<()> {
        let out = std::mem::take(&mut self.tls_mem().outbound);
        if !out.is_empty() {
            self.usb.send_pack(usb::FLAGS_TLS, &out)?;
        }
        Ok(())
    }

    fn tls_mem(&mut self) -> &mut Mem {
        self.tls.as_mut().unwrap().get_mut()
    }

    fn handshake(&mut self) -> Result<()> {
        let ctx = build_tls_server_ctx(self.psk)?;
        let ssl = Ssl::new(&ctx)?;

        self.usb.command(usb::CMD_REQUEST_TLS_CONNECTION, &[0, 0])?;
        let hello = self
            .usb
            .read_pack(usb::FLAGS_TLS, usb::TIMEOUT)
            .context("ClientHello")?;
        let mut mem = Mem::default();
        mem.inbound.extend(hello);

        let mut mid: MidHandshakeSslStream<Mem> = match ssl.accept(mem) {
            Ok(_) => bail!("TLS finished too early"),
            Err(HandshakeError::WouldBlock(m)) => m,
            Err(e) => bail!("TLS handshake: {e}"),
        };
        for _ in 0..8 {
            let out = std::mem::take(&mut mid.get_mut().outbound);
            if !out.is_empty() {
                self.usb.send_pack(usb::FLAGS_TLS, &out)?;
            }
            let msg = self
                .usb
                .read_pack(usb::FLAGS_TLS, usb::TIMEOUT)
                .context("TLS handshake read")?;
            mid.get_mut().inbound.extend(msg);
            match mid.handshake() {
                Ok(stream) => {
                    self.tls_cipher = stream
                        .ssl()
                        .current_cipher()
                        .map(|c| c.name().to_string())
                        .unwrap_or_default();
                    self.tls = Some(stream);
                    self.tls_flush()?;
                    std::thread::sleep(Duration::from_millis(10));
                    return Ok(());
                }
                Err(HandshakeError::WouldBlock(m)) => mid = m,
                Err(e) => bail!("TLS handshake: {e}"),
            }
        }
        bail!("TLS handshake did not finish")
    }

    fn write_register(&self, addr: u16, v0: u8, v1: u8) -> Result<()> {
        let a = addr.to_le_bytes();
        self.usb
            .command(usb::CMD_WRITE_SENSOR_REGISTER, &[0x00, a[0], a[1], v0, v1])
    }

    /// Reset sensor, parse factory OTP, run TLS handshake, upload OTP-patched 256B config, enter FDT mode.
    pub fn start(&mut self) -> Result<()> {
        let r = self.usb.query(usb::CMD_RESET, &[0x05, 20])?;
        if r.first() != Some(&0x01) {
            bail!("sensor reset failed: {}", hex(&r));
        }
        let chip_id = self
            .usb
            .query(usb::CMD_READ_SENSOR_REGISTER, &[0x00, 0x00, 0x00, 4])?;
        if chip_id.len() >= 4 {
            self.chip_id = u16::from_le_bytes([chip_id[2], chip_id[3]]);
        }
        let otp_raw = self.usb.query(usb::CMD_READ_OTP, &[0, 0])?;
        let otp = milan::build_otp_config(&otp_raw);
        self.otp_valid = otp.valid;
        if otp.tcode != 0 {
            self.tcode = otp.tcode;
        }
        if otp.valid && otp.dac_h.iter().all(|&v| v > 0 && v < 0x180) {
            self.finger_dac = otp.dac_h;
            if otp.dac_l.iter().all(|&v| v > 0 && v <= 0x1ff) {
                self.clear_dac = otp.dac_l;
            } else {
                for i in 0..4 {
                    self.clear_dac[i] = clamp_dac(otp.dac_h[i] as i32 + 0x80);
                }
            }
        }
        self.handshake()?;
        let r = self.usb.query(usb::CMD_UPLOAD_CONFIG_MCU, &otp.cfg)?;
        if r.first() != Some(&0x01) {
            bail!("OTP-patched config upload failed: {}", hex(&r));
        }
        self.usb.command(usb::CMD_SET_DRV_STATE, &[0x01, 0x00])?;
        let _pov = self.usb.query(usb::CMD_MCU_GET_POV_IMAGE, &[0, 0])?;
        let clear_bytes = pack_dac_le(self.clear_dac);
        let mut mode = vec![0x0d, 0x01];
        mode.extend_from_slice(&clear_bytes);
        mode.extend_from_slice(&FDT_BASE);
        mode.push(0x00);
        self.usb.command(usb::CMD_MCU_SWITCH_TO_FDT_MODE, &mode)?;
        *mode.last_mut().unwrap() = 0x01;
        let _fdt = self.usb.query(usb::CMD_MCU_SWITCH_TO_FDT_MODE, &mode)?;
        Ok(())
    }

    pub fn grab_raw(
        &mut self,
        reg: u8,
        h0: u8,
        base_dac: [u16; 4],
        dac_delta: i32,
    ) -> Result<Vec<u16>> {
        let shifted = [
            clamp_dac(base_dac[0] as i32 + dac_delta),
            clamp_dac(base_dac[1] as i32 + dac_delta),
            clamp_dac(base_dac[2] as i32 + dac_delta),
            clamp_dac(base_dac[3] as i32 + dac_delta),
        ];
        let mut header = vec![h0, 0x03];
        header.extend_from_slice(&pack_dac_le(shifted));
        self.write_register(0x022c, reg, 0x03)?;
        self.usb.command(usb::CMD_MCU_GET_IMAGE, &header)?;
        let img = self
            .usb
            .read_pack(usb::FLAGS_TLS_DATA, IMAGE_TIMEOUT)
            .context("image")?;
        if img.len() <= 9 {
            bail!("image message too short");
        }
        let tls = self.tls.as_mut().context("session not started")?;
        tls.get_mut().inbound.extend(&img[9..]);
        let mut plain = vec![0u8; PLAIN_BYTES];
        let mut got = 0;
        while got < PLAIN_BYTES {
            match tls.ssl_read(&mut plain[got..]) {
                Ok(0) => bail!("TLS closed"),
                Ok(n) => got += n,
                Err(e) if e.code() == ErrorCode::WANT_READ => {
                    bail!("image record incomplete ({got}/{PLAIN_BYTES})")
                }
                Err(e) => bail!("TLS decrypt: {e}"),
            }
        }
        self.write_register(0x022c, reg, 0x02)?;
        Ok(decode_image(&plain[..RAW_BYTES]))
    }

    pub fn grab_with(&mut self, mode: Mode, dac_delta: i32) -> Result<Vec<u16>> {
        let base_dac = match mode {
            Mode::Finger => self.finger_dac,
            Mode::Clear | Mode::Pr81 => self.clear_dac,
        };
        let (reg, h0) = match mode {
            Mode::Finger => (0x05, 0x45),
            Mode::Clear => (0x0a, 0x01),
            Mode::Pr81 => (0x0a, 0x81),
        };
        self.grab_raw(reg, h0, base_dac, dac_delta)
    }

    /// Capture a validated 4-frame empty-sensor baseline with explicit `(reg, h0, base_dac, delta)`.
    pub fn capture_base_raw(
        &mut self,
        reg: u8,
        h0: u8,
        base_dac: [u16; 4],
        delta: i32,
    ) -> Result<Option<BaseCapture>> {
        let probe = self.grab_with(Mode::Finger, 0)?;
        if saturation(&probe) < 0.75 {
            return Ok(None);
        }
        let mut frames: Vec<Vec<u16>> = Vec::with_capacity(4);
        for _ in 0..4 {
            let f = self.grab_raw(reg, h0, base_dac, delta)?;
            let (m, _sd, sat) = interior_stats(&f);
            if !(1000.0..=3300.0).contains(&m) || sat >= 0.05 || admitted_ratio(&f) <= 0.85 {
                return Ok(None);
            }
            frames.push(f);
        }
        let mut max_rms = 0.0f64;
        for w in frames.windows(2) {
            let mut d2 = 0.0f64;
            let mut cnt = 0usize;
            for y in 4..ROWS - 4 {
                for x in 4..COLS - 4 {
                    let idx = y * COLS + x;
                    let d = w[0][idx] as f64 - w[1][idx] as f64;
                    d2 += d * d;
                    cnt += 1;
                }
            }
            let rms = (d2 / cnt as f64).sqrt();
            if rms > max_rms {
                max_rms = rms;
            }
        }
        if max_rms >= 12.0 {
            return Ok(None);
        }
        let mut avg = vec![0u16; PIXELS];
        for i in 0..PIXELS {
            let s: u32 = frames.iter().map(|f| f[i] as u32).sum();
            avg[i] = ((s + 2) / 4) as u16;
        }
        let (mean, std, _sat) = interior_stats(&avg);
        if !base_frame_valid(&avg) {
            return Ok(None);
        }
        Ok(Some((avg, mean, std, max_rms)))
    }

    /// Capture a validated 4-frame empty-sensor baseline in an explicit `(mode, delta)`.
    pub fn capture_base_mode(&mut self, mode: Mode, delta: i32) -> Result<Option<BaseCapture>> {
        let base_dac = match mode {
            Mode::Finger => self.finger_dac,
            Mode::Clear | Mode::Pr81 => self.clear_dac,
        };
        let (reg, h0) = match mode {
            Mode::Finger => (0x05, 0x45),
            Mode::Clear => (0x0a, 0x01),
            Mode::Pr81 => (0x0a, 0x81),
        };
        self.capture_base_raw(reg, h0, base_dac, delta)
    }

    /// Zero-touch 4-frame Tx45 (`0x45/05`, OTP `finger_dac + 0x28`)
    /// empty-sensor linear baseline. Verifies sensor is empty (`sat >= 0.75`
    /// at `finger_dac + 0x00`) both before and after the 4 frames, and checks
    /// temporal stability (`rms < 12` ADC).
    pub fn capture_base_linear(&mut self) -> Result<Option<LinearBaseCapture>> {
        match self.capture_base_mode(Mode::Finger, TX45_BASE_DAC_DELTA)? {
            Some((avg, mean, std, rms)) => {
                // Confirm sensor stayed empty throughout the 4-frame capture.
                let after = self.grab_with(Mode::Finger, 0)?;
                if saturation(&after) < 0.75 {
                    return Ok(None);
                }
                Ok(Some((
                    avg,
                    Mode::Finger,
                    TX45_BASE_DAC_DELTA,
                    mean,
                    std,
                    rms,
                )))
            }
            None => Ok(None),
        }
    }

    /// True if the sensor currently has no finger resting on it.
    pub fn is_empty(&mut self) -> Result<bool> {
        let probe = self.grab_with(Mode::Finger, 0)?;
        Ok(saturation(&probe) >= 0.75)
    }

    /// Wait until a finger touches (`present = true`) or lifts (`present = false`).
    pub fn wait_finger(&mut self, present: bool, cancel: &dyn Fn() -> bool) -> Result<()> {
        let mut stable = 0;
        loop {
            if cancel() {
                bail!("cancelled");
            }
            let px = self.grab_with(Mode::Finger, 0)?;
            let sat = saturation(&px);
            let ok = if present { sat <= 0.25 } else { sat >= 0.70 };
            stable = if ok { stable + 1 } else { 0 };
            if stable >= 2 {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Capture a short burst of up to `max_frames` individual settled Tx45 frames
    /// (`0x45/05`, OTP `finger_dac`, zero DAC shift) without averaging.
    /// Stops early if the finger lifts (`sat >= 0.25` or `base_mean - frame_mean < 80` ADC).
    pub fn capture_finger_burst(
        &mut self,
        base_mean: f64,
        max_frames: usize,
        wait_lift: bool,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<Vec<u16>>> {
        let max_frames = max_frames.max(1);
        loop {
            if wait_lift {
                self.wait_finger(false, cancel)?;
            }
            self.wait_finger(true, cancel)?;
            std::thread::sleep(Duration::from_millis(60));

            let mut frames: Vec<Vec<u16>> = Vec::with_capacity(max_frames);
            while frames.len() < max_frames {
                if cancel() {
                    bail!("cancelled");
                }
                let f = self.grab_with(Mode::Finger, 0)?;
                let (m, _sd, sat) = interior_stats(&f);
                if sat < 0.25 && (base_mean - m) >= TX45_CONTACT_DIFF_MIN {
                    frames.push(f);
                } else {
                    break;
                }
            }
            if frames.is_empty() {
                continue;
            }
            return Ok(frames);
        }
    }

    /// Pick the single sharpest eligible settled frame from a captured burst.
    pub fn select_best_enroll_frame(milan: &mut MilanCtx, candidates: &[Vec<u16>]) -> usize {
        let mut best_idx = 0usize;
        let mut best_rank = (0u8, 0u8, 0u8, 0u32);
        for (i, f) in candidates.iter().enumerate() {
            if let Ok((ok, q, cov, _, _, tag)) = milan.eval_frame(f) {
                let eligible = ok && tag == 0 && q >= 25 && cov >= 65;
                let rank = (
                    eligible as u8,
                    (ok && tag == 0) as u8,
                    ok as u8,
                    q as u32 * 2 + cov as u32,
                );
                if rank >= best_rank {
                    best_rank = rank;
                    best_idx = i;
                }
            }
        }
        best_idx
    }

    /// Capture the single sharpest eligible settled Tx45 frame from a 4-frame burst.
    pub fn capture_finger(
        &mut self,
        milan: &mut MilanCtx,
        base_mean: f64,
        wait_lift: bool,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<u16>> {
        let mut candidates = self.capture_finger_burst(base_mean, 4, wait_lift, cancel)?;
        let best_idx = Self::select_best_enroll_frame(milan, &candidates);
        Ok(candidates.swap_remove(best_idx))
    }
}

pub fn admitted_ratio(px: &[u16]) -> f64 {
    let (mut ok, mut n) = (0u32, 0u32);
    for r in 2..ROWS - 2 {
        for c in 2..COLS - 2 {
            let v = px[r * COLS + c];
            if v > 100 && v < 3800 {
                ok += 1;
            }
            n += 1;
        }
    }
    ok as f64 / n as f64
}

pub fn base_frame_valid(px: &[u16]) -> bool {
    if px.len() != PIXELS {
        return false;
    }
    let (mean, std, sat) = interior_stats(px);
    (1000.0..=3300.0).contains(&mean)
        && (40.0..=450.0).contains(&std)
        && sat < 0.05
        && admitted_ratio(px) > 0.85
}

pub fn decode_image(raw: &[u8]) -> Vec<u16> {
    let mut p = Vec::with_capacity(PIXELS);
    for c in raw.as_chunks::<6>().0 {
        let c = c.map(u16::from);
        p.push(((c[0] & 0x0f) << 8) | c[1]);
        p.push((c[3] << 4) | (c[0] >> 4));
        p.push(((c[5] & 0x0f) << 8) | c[2]);
        p.push((c[4] << 4) | (c[5] >> 4));
    }
    p
}

pub fn interior_stats(px: &[u16]) -> (f64, f64, f64) {
    let (mut s, mut s2, mut sat, mut n) = (0.0f64, 0.0f64, 0u32, 0u32);
    for r in 4..ROWS - 4 {
        for c in 4..COLS - 4 {
            let v = px[r * COLS + c];
            s += v as f64;
            s2 += (v as f64) * (v as f64);
            if v >= PIXEL_MAX {
                sat += 1;
            }
            n += 1;
        }
    }
    let mean = s / n as f64;
    let var = (s2 / n as f64 - mean * mean).max(0.0);
    (mean, var.sqrt(), sat as f64 / n as f64)
}

/// Fraction of saturated active-area pixels: ~0.99 no finger, ~0 finger.
pub fn saturation(px: &[u16]) -> f64 {
    let (mut sat, mut n) = (0u32, 0u32);
    for r in 2..ROWS - 2 {
        for c in 2..COLS - 2 {
            n += 1;
            sat += (px[r * COLS + c] >= PIXEL_MAX) as u32;
        }
    }
    sat as f64 / n as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls12_psk_loopback_handshake_works() {
        let psk = [0x5au8; 32];
        let sctx = build_tls_server_ctx(psk).unwrap();
        let mut cb = SslContext::builder(SslMethod::tls_client()).unwrap();
        cb.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        cb.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        cb.set_cipher_list("PSK-AES128-CBC-SHA256").unwrap();
        cb.set_psk_client_callback(move |_ssl, _hint, identity, out| {
            let id = b"goodix";
            identity[..id.len()].copy_from_slice(id);
            identity[id.len()] = 0;
            out[..32].copy_from_slice(&psk);
            Ok(32)
        });
        let cctx = cb.build();

        let mut c_mid: Option<MidHandshakeSslStream<Mem>> =
            match Ssl::new(&cctx).unwrap().connect(Mem::default()) {
                Err(HandshakeError::WouldBlock(m)) => Some(m),
                other => panic!("unexpected client start: {other:?}"),
            };
        let mut s_mid: Option<MidHandshakeSslStream<Mem>> = None;
        let mut c_done: Option<SslStream<Mem>> = None;
        let mut s_done: Option<SslStream<Mem>> = None;

        for _ in 0..10 {
            if let Some(cm) = c_mid.take() {
                let to_srv = std::mem::take(&mut cm.get_ref().outbound.clone());
                let mut cm = cm;
                cm.get_mut().outbound.clear();
                if !to_srv.is_empty() {
                    if let Some(sm) = s_mid.as_mut() {
                        sm.get_mut().inbound.extend(to_srv);
                    } else if let Some(sd) = s_done.as_mut() {
                        sd.get_mut().inbound.extend(to_srv);
                    } else {
                        let mut m = Mem::default();
                        m.inbound.extend(to_srv);
                        match Ssl::new(&sctx).unwrap().accept(m) {
                            Ok(s) => s_done = Some(s),
                            Err(HandshakeError::WouldBlock(sm)) => s_mid = Some(sm),
                            Err(e) => panic!("server accept failed: {e}"),
                        }
                    }
                }
                c_mid = Some(cm);
            }
            if let Some(sm) = s_mid.take() {
                match sm.handshake() {
                    Ok(mut s) => {
                        let to_cli = std::mem::take(&mut s.get_mut().outbound);
                        if let Some(cm) = c_mid.as_mut() {
                            cm.get_mut().inbound.extend(to_cli);
                        }
                        s_done = Some(s);
                    }
                    Err(HandshakeError::WouldBlock(mut sm2)) => {
                        let to_cli = std::mem::take(&mut sm2.get_mut().outbound);
                        if let Some(cm) = c_mid.as_mut() {
                            cm.get_mut().inbound.extend(to_cli);
                        }
                        s_mid = Some(sm2);
                    }
                    Err(e) => panic!("server handshake failed: {e}"),
                }
            }
            if let Some(cm) = c_mid.take() {
                match cm.handshake() {
                    Ok(mut c) => {
                        let to_srv = std::mem::take(&mut c.get_mut().outbound);
                        if let Some(sm) = s_mid.as_mut() {
                            sm.get_mut().inbound.extend(to_srv);
                        } else if let Some(sd) = s_done.as_mut() {
                            sd.get_mut().inbound.extend(to_srv);
                        }
                        c_done = Some(c);
                    }
                    Err(HandshakeError::WouldBlock(mut cm2)) => {
                        let to_srv = std::mem::take(&mut cm2.get_mut().outbound);
                        if let Some(sm) = s_mid.as_mut() {
                            sm.get_mut().inbound.extend(to_srv);
                        }
                        c_mid = Some(cm2);
                    }
                    Err(e) => panic!("client handshake failed: {e}"),
                }
            }
            if c_done.is_some() && s_done.is_some() {
                break;
            }
        }
        let mut c = c_done.expect("client handshake completed");
        let mut s = s_done.expect("server handshake completed");
        assert_eq!(
            s.ssl().current_cipher().unwrap().name(),
            "PSK-AES128-CBC-SHA256"
        );
        c.ssl_write(b"goodix-frame-test").unwrap();
        let wire = std::mem::take(&mut c.get_mut().outbound);
        s.get_mut().inbound.extend(wire);
        let mut plain = [0u8; 32];
        let n = s.ssl_read(&mut plain).unwrap();
        assert_eq!(&plain[..n], b"goodix-frame-test");
    }
}
