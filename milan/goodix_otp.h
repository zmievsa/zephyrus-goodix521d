#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* CRC-8-CCITT (poly 0x07, init 0x00, xorout 0xFF) from Wbdi.dll @ 0x02fc50 */
uint8_t goodix_crc8_otp(const uint8_t *data, size_t len);

/* 16-bit config checksum from Wbdi.dll @ 0x043bcc: -(0xa5a5 + sum(u16[0..126])) */
uint16_t goodix_cfg_checksum(const uint8_t cfg[GOODIX_521D_CFG_LEN]);

/* Verify 64-byte GF5298/HuHv OTP (Wbdi.dll CheckSensorOtpHuHv @ 0x053d6c) */
bool goodix_otp_verify_huhv(const uint8_t *otp, size_t len);

/* Verify 32-byte GF5288/HV OTP (Wbdi.dll CheckSensorOtpHV @ 0x053c0c) */
bool goodix_otp_verify_hv(const uint8_t *otp, size_t len);

/* Parse 64-byte GF5298/HuHv OTP into tcode, fdt_tcode, deltas, fdt_offset, 4x DAC */
bool goodix_otp_parse_huhv(const uint8_t *otp, size_t len, GoodixOtpInfo *info);

/* Default 256-byte GF5298 sensor config extracted from Wbdi.dll @ RVA 0x13c4e0 */
extern const uint8_t goodix_gf5298_default_cfg[GOODIX_521D_CFG_LEN];

/* Patch a 16-bit register value inside a config section and recompute checksum
 * (Wbdi.dll @ 0x043b50) */
bool goodix_cfg_patch_reg(uint8_t cfg[GOODIX_521D_CFG_LEN],
                          uint16_t start_off, uint16_t end_off,
                          uint16_t reg_addr, uint16_t new_val,
                          uint16_t *old_val);

/* Build OTP-patched 256-byte GF5298 chip config (Wbdi.dll milanhuhv.c::GetChipConfig) */
bool goodix_build_gf5298_config(const GoodixOtpInfo *otp,
                                uint8_t out_cfg[GOODIX_521D_CFG_LEN]);

/* FDT down/up base calculation (Wbdi.dll milanhvser.c @ 0x051660 / 0x0519ac) */
void goodix_calc_fdt_down_base(const uint8_t *raw_base, size_t base_len,
                               uint16_t delta_down, uint8_t *out_base);

void goodix_calc_fdt_up_base(const uint8_t *raw_base, size_t base_len,
                             uint16_t touch_mask, uint16_t delta_up,
                             uint8_t *out_base);

#ifdef __cplusplus
}
#endif
