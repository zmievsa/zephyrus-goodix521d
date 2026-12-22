#include "goodix_otp.h"

#include <string.h>

/* GF5298 (Milan HUHV, 64x80, chip 0x220f) 256-byte default sensor config
 * extracted directly from Wbdi.dll @ RVA 0x13c4e0 */
const uint8_t goodix_gf5298_default_cfg[GOODIX_521D_CFG_LEN] = {
    0x70, 0x11, 0x60, 0x71, 0x2c, 0x9d, 0x2c, 0xc9, 0x1c, 0xe5, 0x18, 0xfd, 0x00, 0xfd, 0x00, 0xfd,
    0x03, 0xba, 0x00, 0x01, 0x80, 0xca, 0x00, 0x08, 0x00, 0x84, 0x00, 0xbe, 0xc3, 0x86, 0x00, 0xb1,
    0xb6, 0x88, 0x00, 0xba, 0xba, 0x8a, 0x00, 0xb3, 0xb3, 0x8c, 0x00, 0xbc, 0xbc, 0x8e, 0x00, 0xb1,
    0xb1, 0x90, 0x00, 0xbb, 0xbb, 0x92, 0x00, 0xb1, 0xb1, 0x94, 0x00, 0x00, 0x00, 0x96, 0x00, 0x00,
    0x00, 0x98, 0x00, 0x00, 0x00, 0x9a, 0x00, 0x00, 0x00, 0xd2, 0x00, 0x00, 0x00, 0xd4, 0x00, 0x00,
    0x00, 0xd6, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x50, 0x00, 0x01, 0x05, 0xd0, 0x00, 0x00,
    0x00, 0x70, 0x00, 0x00, 0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x20, 0x00, 0x10,
    0x40, 0x2a, 0x01, 0x02, 0x04, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x01,
    0x00, 0x5c, 0x00, 0x01, 0x01, 0x56, 0x00, 0x24, 0x20, 0x58, 0x00, 0x01, 0x02, 0x32, 0x00, 0x04,
    0x02, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x00, 0x58, 0x82, 0x00, 0x7f, 0x08, 0x2a, 0x01, 0x82,
    0x07, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14, 0x00, 0x80, 0x00, 0x01, 0x40, 0x5c, 0x00, 0x00,
    0x01, 0x56, 0x00, 0x06, 0x14, 0x58, 0x00, 0x04, 0x02, 0x32, 0x00, 0x0c, 0x02, 0x66, 0x00, 0x00,
    0x02, 0x7c, 0x00, 0x00, 0x58, 0x82, 0x00, 0x7f, 0x08, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x01,
    0x01, 0x54, 0x00, 0x00, 0x01, 0x62, 0x00, 0x08, 0x04, 0x64, 0x00, 0x10, 0x00, 0x66, 0x00, 0x00,
    0x02, 0x7c, 0x00, 0x00, 0x58, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0xfb, 0x00, 0x52, 0x00, 0x08,
    0x00, 0x54, 0x00, 0x00, 0x01, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x00, 0x58, 0x20, 0x02, 0xfc,
};

uint8_t goodix_crc8_otp(const uint8_t *data, size_t len) {
    uint8_t crc = 0x00;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            if (crc & 0x80)
                crc = (uint8_t)((crc << 1) ^ 0x07);
            else
                crc = (uint8_t)(crc << 1);
        }
    }
    return (uint8_t)(~crc);
}

uint16_t goodix_cfg_checksum(const uint8_t cfg[GOODIX_521D_CFG_LEN]) {
    uint16_t sum = 0xA5A5u;
    for (size_t i = 0; i < 0x7F; i++) {
        uint16_t w = (uint16_t)cfg[i * 2] | ((uint16_t)cfg[i * 2 + 1] << 8);
        sum = (uint16_t)(sum + w);
    }
    return (uint16_t)(-sum);
}

bool goodix_otp_verify_huhv(const uint8_t *otp, size_t len) {
    if (!otp || len != 64)
        return false;
    uint8_t buf[63];
    /* Skip byte 0x1E (CRC byte), copy [0..0x1D] and [0x1F..0x3F] */
    memcpy(buf, otp, 0x1E);
    memcpy(buf + 0x1E, otp + 0x1F, 64 - 0x1F);
    return goodix_crc8_otp(buf, 63) == otp[0x1E];
}

bool goodix_otp_verify_hv(const uint8_t *otp, size_t len) {
    if (!otp || len != 32)
        return false;
    uint8_t buf[31];
    memcpy(buf, otp, 0x19);
    memcpy(buf + 0x19, otp + 0x1A, 32 - 0x1A);
    return goodix_crc8_otp(buf, 31) == otp[0x19];
}

bool goodix_otp_parse_huhv(const uint8_t *otp, size_t len, GoodixOtpInfo *info) {
    if (!otp || !info || len < 64)
        return false;

    memset(info, 0, sizeof(*info));
    memcpy(info->raw, otp, 64);
    info->raw_len = 64;
    info->valid = goodix_otp_verify_huhv(otp, 64);

    /* _MilanHvSerHuGetTcodeAndDiffFromOtp (Wbdi.dll @ 0x052068) */
    info->tcode = otp[0x1B] ? (uint16_t)(otp[0x1B] * 2u) : 0;
    uint8_t b17 = otp[0x17];
    uint8_t v = (uint8_t)((b17 & 0x3Eu) >> 1);
    if (v != 0) {
        info->diff = (uint16_t)((v + 1u) / 3u);
        info->touch_diff = info->diff;
        info->delta_down = (uint16_t)((v + 1u) / 3u);
        info->delta_up = (info->delta_down >= 2) ? (uint16_t)(info->delta_down - 2u) : 0;
        info->delta_nav = (uint16_t)(((uint32_t)(v + 1u) << 7) / 100u);
    } else {
        info->diff = 0;
        info->touch_diff = 0;
        info->delta_down = 0x0D;
        info->delta_up = 0x0B;
        info->delta_nav = 0x28;
    }
    info->delta_img = 0xC8;
    info->tx_hv_flag = (b17 & 0x80u) ? 1 : 0;
    info->fdt_tcode = otp[0x20];
    info->fdt_offset = (uint8_t)(otp[0x11] >> 6);

    /* DAC channel 0 from [0x11, 0x16, 0x1F] */
    if (otp[0x11] != 0 && otp[0x16] != 0 && otp[0x1F] != 0) {
        info->dac_h[0] = (uint16_t)(((uint16_t)(otp[0x11] & 0x01u) << 8) | otp[0x16]);
        info->dac_l[0] = (uint16_t)(((uint16_t)(otp[0x11] & 0x40u) << 2) | otp[0x1F]);
    }
    /* Overridden by [0x17, 0x1A, 0x21] if all non-zero */
    if (b17 != 0 && otp[0x1A] != 0 && otp[0x21] != 0) {
        info->dac_h[0] = (uint16_t)(((uint16_t)(b17 & 0x01u) << 8) | otp[0x1A]);
        info->dac_l[0] = (uint16_t)(((uint16_t)(b17 & 0x40u) << 2) | otp[0x21]);
    }
    /* DAC channels 1..3 from 0x28..0x2E */
    uint8_t b28 = otp[0x28];
    if (b28 != 0) {
        if (otp[0x29] != 0 && otp[0x2C] != 0) {
            info->dac_l[1] = (uint16_t)(((uint16_t)(b28 & 0x01u) << 8) | otp[0x29]);
            info->dac_h[1] = (uint16_t)(((uint16_t)(b28 & 0x08u) << 5) | otp[0x2C]);
        }
        if (otp[0x2A] != 0 && otp[0x2D] != 0) {
            info->dac_l[2] = (uint16_t)(((uint16_t)(b28 & 0x02u) << 7) | otp[0x2A]);
            info->dac_h[2] = (uint16_t)(((uint16_t)(b28 & 0x10u) << 4) | otp[0x2D]);
        }
        if (otp[0x2B] != 0 && otp[0x2E] != 0) {
            info->dac_l[3] = (uint16_t)(((uint16_t)(b28 & 0x04u) << 6) | otp[0x2B]);
            info->dac_h[3] = (uint16_t)(((uint16_t)(b28 & 0x20u) << 3) | otp[0x2E]);
        }
    }

    return true;
}

bool goodix_cfg_patch_reg(uint8_t cfg[GOODIX_521D_CFG_LEN],
                          uint16_t start_off, uint16_t end_off,
                          uint16_t reg_addr, uint16_t new_val,
                          uint16_t *old_val) {
    if (!cfg || reg_addr == 0 || end_off > GOODIX_521D_CFG_LEN)
        return false;

    for (size_t off = start_off; off + 4 <= end_off; off += 4) {
        uint16_t reg = (uint16_t)cfg[off] | ((uint16_t)cfg[off + 1] << 8);
        if (reg == reg_addr) {
            if (old_val) {
                *old_val = (uint16_t)cfg[off + 2] | ((uint16_t)cfg[off + 3] << 8);
            }
            cfg[off + 2] = (uint8_t)(new_val & 0xFF);
            cfg[off + 3] = (uint8_t)((new_val >> 8) & 0xFF);
            uint16_t csum = goodix_cfg_checksum(cfg);
            cfg[0xFE] = (uint8_t)(csum & 0xFF);
            cfg[0xFF] = (uint8_t)((csum >> 8) & 0xFF);
            return true;
        }
    }
    return false;
}

bool goodix_build_gf5298_config(const GoodixOtpInfo *otp,
                                uint8_t out_cfg[GOODIX_521D_CFG_LEN]) {
    if (!out_cfg)
        return false;
    memcpy(out_cfg, goodix_gf5298_default_cfg, GOODIX_521D_CFG_LEN);

    uint16_t csum = goodix_cfg_checksum(out_cfg);
    out_cfg[0xFE] = (uint8_t)(csum & 0xFF);
    out_cfg[0xFF] = (uint8_t)((csum >> 8) & 0xFF);

    if (!otp || !otp->valid)
        return true;

    /* Exact patching sequence from Wbdi.dll milanhuhv.c::GetChipConfig (0x04dd81..0x04ddff) */
    uint16_t fdt_start = out_cfg[0x05];
    uint16_t fdt_end   = (uint16_t)(fdt_start + out_cfg[0x06]);
    uint16_t img_start = out_cfg[0x09];
    uint16_t img_end   = (uint16_t)(img_start + out_cfg[0x0A]);

    if (otp->tcode != 0) {
        goodix_cfg_patch_reg(out_cfg, img_start, img_end, 0x005C, otp->tcode, NULL);
    }
    if (otp->fdt_tcode != 0) {
        goodix_cfg_patch_reg(out_cfg, fdt_start, fdt_end, 0x005C, otp->fdt_tcode, NULL);
    } else if (otp->tcode != 0) {
        goodix_cfg_patch_reg(out_cfg, fdt_start, fdt_end, 0x005C, otp->tcode, NULL);
    }
    if (otp->delta_down != 0) {
        uint16_t fdt_delta = (uint16_t)((otp->delta_down << 8) | 0x0080u);
        goodix_cfg_patch_reg(out_cfg, fdt_start, fdt_end, 0x0082, fdt_delta, NULL);
    }
    if (otp->fdt_offset != 0) {
        uint16_t old_val = 0;
        if (goodix_cfg_patch_reg(out_cfg, fdt_start, fdt_end, 0x0056, 0, &old_val)) {
            uint16_t patched = (uint16_t)((old_val & 0xFCFFu) | ((uint16_t)(otp->fdt_offset & 0x03u) << 8));
            goodix_cfg_patch_reg(out_cfg, fdt_start, fdt_end, 0x0056, patched, NULL);
        }
    }
    return true;
}

void goodix_calc_fdt_down_base(const uint8_t *raw_base, size_t base_len,
                               uint16_t delta_down, uint8_t *out_base) {
    if (!raw_base || !out_base)
        return;
    for (size_t i = 0; i + 1 < base_len; i += 2) {
        uint16_t w = (uint16_t)raw_base[i] | ((uint16_t)raw_base[i + 1] << 8);
        uint16_t b = (uint16_t)((w >> 1) + delta_down);
        uint16_t packed = (uint16_t)(((b & 0xFFu) << 8) | (b & 0xFFu));
        out_base[i]     = (uint8_t)(packed & 0xFFu);
        out_base[i + 1] = (uint8_t)((packed >> 8) & 0xFFu);
    }
}

void goodix_calc_fdt_up_base(const uint8_t *raw_base, size_t base_len,
                             uint16_t touch_mask, uint16_t delta_up,
                             uint8_t *out_base) {
    if (!raw_base || !out_base)
        return;
    size_t n_areas = base_len / 2;
    for (size_t a = 0; a < n_areas; a++) {
        uint16_t w = (uint16_t)raw_base[a * 2] | ((uint16_t)raw_base[a * 2 + 1] << 8);
        uint16_t val;
        if ((touch_mask >> a) & 1u) {
            uint16_t b = (uint16_t)((w >> 1) + delta_up);
            val = (uint16_t)(((b & 0xFFu) << 8) | (b & 0xFFu));
        } else {
            uint16_t b = (delta_up >= 2) ? (uint16_t)(delta_up - 2u) : 0;
            val = (uint16_t)(((b & 0xFFu) << 8) | (b & 0xFFu));
        }
        out_base[a * 2]     = (uint8_t)(val & 0xFFu);
        out_base[a * 2 + 1] = (uint8_t)((val >> 8) & 0xFFu);
    }
}
