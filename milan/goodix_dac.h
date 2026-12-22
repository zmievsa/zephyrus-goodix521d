#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Dynamic DAC adjustment (ported from Wbdi.dll milanhvdacadj.c dacAdjust_version_00.00.06) */
typedef enum {
    GOODIX_DAC_ADJUST_NONE  = 0,
    GOODIX_DAC_ADJUST_UPPER = 1,
    GOODIX_DAC_ADJUST_LOWER = 2,
} GoodixDacAdjustDir;

typedef struct {
    uint32_t chip_type;
    uint32_t adjust_type;        /* 1 = reverse HV10V, 2 = positive */
    uint16_t width;
    uint16_t height;
    uint16_t tcode_otp;
    uint16_t dac_h_otp;
    int16_t  dac_h_dynamic;
    uint16_t lower_bound;        /* 0x3E8 (1000) or 0xBB8 (3000) */
    uint16_t upper_bound;        /* 0xCE4 (3300) or 0x320 (800) */
    uint16_t lower_target;       /* 0x514 (1300) or 0xA8C (2700) */
    uint16_t upper_target;       /* 0xBB8 (3000) or 0x44C (1100) */
    uint16_t sat_low;            /* 0x190 (400) */
    uint16_t sat_high;           /* 0xE10 (3600) */
    int16_t  min_dac;
    int16_t  max_dac;
    float    slope;              /* ADC counts per DAC step */
    uint16_t press_mean;
    GoodixDacAdjustDir dir;
    uint16_t adjust_count;
} GoodixDacAdjustCtx;

void goodix_dac_adjust_init(GoodixDacAdjustCtx *ctx,
                            uint32_t chip_type,
                            uint32_t adjust_type,
                            uint16_t width, uint16_t height,
                            uint16_t tcode_otp, uint16_t dac_h_otp);

/* Compute trimmed press mean of raw frame (excluding saturated border pixels) */
uint16_t goodix_calc_press_mean(const GoodixRawFrame *frame);

/* Evaluate frame exposure and compute next dac_h step.
 * Returns true if DAC was adjusted and a second capture should be taken. */
bool goodix_dac_adjust_step(GoodixDacAdjustCtx *ctx, const GoodixRawFrame *frame);

/* Broken pixel check (ported from Wbdi.dll brokencheck.c v1.3.4) */
typedef struct {
    uint32_t broken_pixels;
    uint32_t enroll_threshold;
    uint32_t study_threshold;
    bool     allow_enroll;
    bool     allow_study;
} GoodixBrokenCheckResult;

void goodix_broken_pixel_check(const GoodixRawFrame *empty_base,
                               const GoodixRawFrame *frame,
                               GoodixBrokenCheckResult *out);

#ifdef __cplusplus
}
#endif
