#include "goodix_dac.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

void goodix_dac_adjust_init(GoodixDacAdjustCtx *ctx,
                            uint32_t chip_type,
                            uint32_t adjust_type,
                            uint16_t width, uint16_t height,
                            uint16_t tcode_otp, uint16_t dac_h_otp) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->chip_type = chip_type;
    ctx->adjust_type = (adjust_type == 1 || adjust_type == 2) ? adjust_type : 2;
    ctx->width = width;
    ctx->height = height;
    ctx->tcode_otp = tcode_otp ? tcode_otp : 0x50;
    ctx->dac_h_otp = dac_h_otp ? dac_h_otp : 0x100;
    ctx->dac_h_dynamic = (int16_t)ctx->dac_h_otp;

    /* Slope approximation from Wbdi.dll HVDacDynamicAdjustArgInit (0x050841..0x0508be) */
    ctx->slope = (float)ctx->tcode_otp * 0.22f;
    if (ctx->slope < 4.0f) ctx->slope = 16.0f;

    ctx->sat_low = 400;   /* 0x0190 */
    ctx->sat_high = 3600; /* 0x0E10 */

    uint16_t min_range, max_range;
    if (ctx->adjust_type == 2) {
        /* Positive HV mode (0x050882) */
        ctx->lower_bound  = 1000; /* 0x03E8 */
        ctx->upper_bound  = 3300; /* 0x0CE4 */
        ctx->lower_target = 1300; /* 0x0514 */
        ctx->upper_target = 3000; /* 0x0BB8 */
        min_range = 1600;         /* 0x0640 */
        max_range = 1600;         /* 0x0640 */
    } else {
        /* Reverse HV10V mode (0x0508C9) */
        ctx->lower_bound  = 800;  /* 0x0320 */
        ctx->upper_bound  = 3000; /* 0x0BB8 */
        ctx->lower_target = 1100; /* 0x044C */
        ctx->upper_target = 2700; /* 0x0A8C */
        min_range = 300;          /* 0x012C */
        max_range = 800;          /* 0x0320 */
    }

    int step_min = (int)((float)min_range / ctx->slope);
    int step_max = (int)((float)max_range / ctx->slope);
    int mn = (int)ctx->dac_h_otp - step_min - 1;
    int mx = (int)ctx->dac_h_otp + step_max + 1;
    if (mn < 0) mn = 0;
    if (mx > 0x1FF) mx = 0x1FF;
    ctx->min_dac = (int16_t)mn;
    ctx->max_dac = (int16_t)mx;
}

uint16_t goodix_calc_press_mean(const GoodixRawFrame *frame) {
    if (!frame || frame->width < 4 || frame->height < 4)
        return 0;
    /* Exclude outer 2-pixel border which can saturate on 10019 units */
    uint64_t sum = 0;
    uint32_t cnt = 0;
    for (uint16_t y = 2; y < frame->height - 2; y++) {
        for (uint16_t x = 2; x < frame->width - 2; x++) {
            sum += frame->pixels[(size_t)y * frame->width + x];
            cnt++;
        }
    }
    return cnt ? (uint16_t)(sum / cnt) : 0;
}

bool goodix_dac_adjust_step(GoodixDacAdjustCtx *ctx, const GoodixRawFrame *frame) {
    if (!ctx || !frame)
        return false;

    ctx->press_mean = goodix_calc_press_mean(frame);
    int16_t prev_dac = ctx->dac_h_dynamic;

    if (ctx->press_mean < ctx->lower_bound) {
        ctx->dir = GOODIX_DAC_ADJUST_LOWER;
    } else if (ctx->press_mean > ctx->upper_bound) {
        ctx->dir = GOODIX_DAC_ADJUST_UPPER;
    } else {
        ctx->dir = GOODIX_DAC_ADJUST_NONE;
        return false;
    }

    /* Exact DacAdjustOneStep logic (Wbdi.dll @ 0x050338) */
    int delta = 0;
    if (ctx->dir == GOODIX_DAC_ADJUST_UPPER) {
        delta = (int)ctx->press_mean - (int)ctx->upper_target;
    } else if (ctx->dir == GOODIX_DAC_ADJUST_LOWER) {
        delta = (int)ctx->lower_target - (int)ctx->press_mean;
    }
    if (delta <= 0)
        return false;

    int adjust = (delta / 3 > 100) ? 300 : delta;
    int16_t adc_step = (int16_t)((float)adjust / ctx->slope);
    if (adc_step < 1) adc_step = 1;

    /* On GF5298 positive HV, increasing DAC lowers ADC and decreasing DAC raises ADC
     * (empirically verified on GA503QS: delta=0 -> mean 3954, delta=+0x28 -> mean 2575). */
    if (ctx->dir == GOODIX_DAC_ADJUST_LOWER) {
        ctx->dac_h_dynamic = (int16_t)(ctx->dac_h_dynamic - adc_step);
    } else {
        ctx->dac_h_dynamic = (int16_t)(ctx->dac_h_dynamic + adc_step);
    }

    if (ctx->dac_h_dynamic > ctx->max_dac) ctx->dac_h_dynamic = ctx->max_dac;
    if (ctx->dac_h_dynamic < ctx->min_dac) ctx->dac_h_dynamic = ctx->min_dac;

    ctx->adjust_count++;
    return ctx->dac_h_dynamic != prev_dac;
}

static int cmp_u16(const void *a, const void *b) {
    uint16_t va = *(const uint16_t *)a;
    uint16_t vb = *(const uint16_t *)b;
    return (va > vb) - (va < vb);
}

void goodix_broken_pixel_check(const GoodixRawFrame *empty_base,
                               const GoodixRawFrame *frame,
                               GoodixBrokenCheckResult *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->enroll_threshold = 45;
    out->study_threshold = 30;
    out->allow_enroll = true;
    out->allow_study = true;

    const GoodixRawFrame *src = frame ? frame : empty_base;
    if (!src || src->width < 4 || src->height < 4)
        return;

    size_t npix = (size_t)src->width * src->height;
    uint16_t diffs[GOODIX_MAX_PIXELS];
    size_t n = 0;

    /* Compute local absolute deviation from 4-neighbors (broken_check_version_v1.3.4) */
    for (uint16_t y = 1; y < src->height - 1; y++) {
        for (uint16_t x = 1; x < src->width - 1; x++) {
            size_t idx = (size_t)y * src->width + x;
            int c = (int)src->pixels[idx];
            int nb = ((int)src->pixels[idx - 1] + (int)src->pixels[idx + 1] +
                      (int)src->pixels[idx - src->width] + (int)src->pixels[idx + src->width]) / 4;
            int d = abs(c - nb);
            if (empty_base && frame && empty_base->width == frame->width && empty_base->height == frame->height) {
                int bc = (int)empty_base->pixels[idx];
                int bnb = ((int)empty_base->pixels[idx - 1] + (int)empty_base->pixels[idx + 1] +
                           (int)empty_base->pixels[idx - src->width] + (int)empty_base->pixels[idx + src->width]) / 4;
                int bd = abs(bc - bnb);
                if (bd > d) d = bd;
            }
            diffs[n++] = (uint16_t)(d > 4095 ? 4095 : d);
        }
    }

    if (n < 32) return;
    qsort(diffs, n, sizeof(uint16_t), cmp_u16);

    /* Compute robust baseline std from central 80% */
    uint64_t sum = 0, sq = 0;
    size_t lo = n / 10, hi = (n * 9) / 10;
    size_t cnt = hi - lo;
    for (size_t i = lo; i < hi; i++) {
        sum += diffs[i];
        sq += (uint64_t)diffs[i] * diffs[i];
    }
    double mean = (double)sum / (double)cnt;
    double var = ((double)sq / (double)cnt) - mean * mean;
    double sd = sqrt(var > 1.0 ? var : 1.0);
    double thresh = mean + 6.0 * sd;
    if (thresh < 350.0) thresh = 350.0;

    uint32_t broken = 0;
    for (size_t i = 0; i < n; i++) {
        if ((double)diffs[i] > thresh) broken++;
    }
    (void)npix;
    out->broken_pixels = broken;
    out->allow_enroll = (broken <= out->enroll_threshold);
    out->allow_study  = (broken <= out->study_threshold);
}
