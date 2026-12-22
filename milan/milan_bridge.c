/*
 * Thin C11 bridge between the Rust goodix521d private-key TLS-PSK daemon and:
 *   1. Factory OTP 256B GF5298 config builder (goodix_otp.c)
 *   2. Dynamic DAC adjustment with verified GA503QS polarity (goodix_dac.c)
 *   3. Clean-room LGPL-2.1-or-later Goodix Milan Algorithm Type 17 native engine
 *      (libgoodix521d-native.so, 64x80 profile 12 / Milan_v_3.01.09.11)
 *
 * All Milan Type-17 matching thresholds, quality/coverage/tag gates, duplicate
 * area rollback, and adaptive study rules are delegated unmodified to
 * libgoodix521d-native.so.
 */

#include "goodix_dac.h"
#include "goodix_otp.h"
#include "goodix_types.h"

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MILAN17_ROWS         64
#define MILAN17_COLS         80
#define MILAN17_PIXELS       (MILAN17_ROWS * MILAN17_COLS)
#define MILAN17_TEMPLATE_MAX (384u * 1024u)

/* Tx45 (0x45/05, 10V HV) has ~6x higher capacitive sensitivity than PR81.
 * Scaling the flat-fielded difference by 0.30 brings Tx45 ridge amplitude
 * into Milan Type-17's calibrated dynamic range while preserving its ~6x SNR
 * advantage and keeping 100% of clean frames at classification tag == 0. */
#define TX45_DIFF_SCALE     0.30
#define TX45_DOME_SIGMA     4.0
#define TX45_DOME_GAIN_MIN  0.40
#define TX45_DOME_GAIN_MAX  2.00

/* Public ABI of libgoodix521d-native.so (LGPL-2.1-or-later, 521d-enrollment-session.h + worker-api.c) */
typedef struct Gx521dTemplate Gx521dTemplate;

typedef struct {
    Gx521dTemplate *tpl;
    uint16_t required;
    uint16_t accepted;
    int32_t progress;
    int32_t previous_overlap;
    int32_t overlap;
    int32_t detail;
    int32_t retry;
} Gx521dEnrollmentSession;

extern int gx_worker_preprocess(const uint16_t *background, const uint16_t *raw,
                                uint8_t *pixels, int32_t result[3]);
extern void *gx_worker_load(const uint8_t *bytes, size_t size);
extern void gx_worker_delete(void *pointer);
extern int gx_worker_identify(void *pointer, const uint8_t *pixels,
                              int quality, int coverage, int flags,
                              int32_t result[4]);
extern size_t gx_worker_export(void *pointer, uint8_t *bytes, size_t capacity);

extern Gx521dEnrollmentSession *gx521d_enrollment_start(unsigned required);
extern int gx521d_enrollment_add(Gx521dEnrollmentSession *s,
                                 const uint8_t pixels[MILAN17_PIXELS],
                                 int quality, int coverage,
                                 uint32_t *status, int32_t cq[2]);
extern int gx521d_enrollment_delete_image(Gx521dEnrollmentSession *s);
extern void gx521d_enrollment_finish(Gx521dEnrollmentSession *s);
extern size_t gx521d_template_export(const Gx521dTemplate *in, uint8_t *bytes, size_t capacity);

/* Enroll return status codes shared with src/milan.rs */
enum {
    MILAN_ENROLL_OK             = 0,
    MILAN_ENROLL_LOW_QUALITY    = 1,
    MILAN_ENROLL_LOW_COVERAGE   = 2,
    MILAN_ENROLL_DUPLICATE_AREA = 3,
    MILAN_ENROLL_RETRY_PREPROC  = 4,
    MILAN_ENROLL_COMPLETED      = 5,
    MILAN_ENROLL_ERROR          = 6,
};

typedef struct {
    GoodixDacAdjustCtx dac;
    uint16_t           bg_64x80[MILAN17_PIXELS];
    bool               has_base;
    /* Per-pixel silicon flat-field calibration in transposed 64x80 space:
     * removes static DAC-offset/PRNU fixed pattern and compensates bezel-edge
     * capacitive sensitivity rolloff via frame-centered dome gain. */
    double             ff_static[MILAN17_PIXELS];
    double             ff_gain[MILAN17_PIXELS];
    double             ff_gm;
    double             ff_scale;
    bool               has_ff;
} MilanCtx;

typedef struct {
    Gx521dEnrollmentSession *sess;
    uint32_t                 required;
} MilanEnroll;

typedef struct {
    int32_t  matched;
    int32_t  matched_index;
    int32_t  status;
    int32_t  decision;
    int32_t  study_action;
    int32_t  study_selected;
    int32_t  pre_rc;
    int32_t  pre_status;
    uint8_t  quality;
    uint8_t  coverage;
    int32_t  template_updated;
} MilanIdentifyOut;

/* Raw transpose: sensor layout (80 rows x 64 cols) -> Milan Type-17 layout (64 rows x 80 cols).
 * Matches FreshHomie bridge.py::transform(): out[(p & 63) * 80 + (p >> 6)] = raw[p]. */
static void transpose_raw_80x64_to_64x80(const uint16_t in[MILAN17_PIXELS],
                                         uint16_t out[MILAN17_PIXELS]) {
    for (size_t p = 0; p < MILAN17_PIXELS; p++) {
        uint16_t v = in[p];
        if (v > 4095) v = 4095;
        out[((p & 63u) * 80u) + (p >> 6)] = v;
    }
}

static void gauss_sep_64x80(const double in[MILAN17_PIXELS],
                            double out[MILAN17_PIXELS],
                            double sigma) {
    int rad = (int)ceil(sigma * 3.0);
    if (rad > 24) rad = 24;
    double k[49];
    double ks = 0.0;
    for (int i = -rad; i <= rad; i++) {
        k[i + rad] = exp(-0.5 * (double)(i * i) / (sigma * sigma));
        ks += k[i + rad];
    }
    for (int i = 0; i <= 2 * rad; i++) k[i] /= ks;

    double tmp[MILAN17_PIXELS];
    for (int y = 0; y < MILAN17_ROWS; y++) {
        for (int x = 0; x < MILAN17_COLS; x++) {
            double s = 0.0;
            for (int dx = -rad; dx <= rad; dx++) {
                int xx = x + dx;
                if (xx < 0) xx = 0;
                if (xx >= MILAN17_COLS) xx = MILAN17_COLS - 1;
                s += in[y * MILAN17_COLS + xx] * k[dx + rad];
            }
            tmp[y * MILAN17_COLS + x] = s;
        }
    }
    for (int y = 0; y < MILAN17_ROWS; y++) {
        for (int x = 0; x < MILAN17_COLS; x++) {
            double s = 0.0;
            for (int dy = -rad; dy <= rad; dy++) {
                int yy = y + dy;
                if (yy < 0) yy = 0;
                if (yy >= MILAN17_ROWS) yy = MILAN17_ROWS - 1;
                s += tmp[yy * MILAN17_COLS + x] * k[dy + rad];
            }
            out[y * MILAN17_COLS + x] = s;
        }
    }
}

/* Prepare a transposed live frame for Milan Type-17 preprocessing.
 * When flat-field calibration is loaded (Tx45 mode):
 *   1. Subtract static silicon PRNU/DAC-step fixed pattern: dc = (bg - lv) - (static - gm)
 *   2. Apply frame-centered bezel-dome gain boost: out_d = M_t + (dc - M_t) * gain
 *      (centering on per-frame interior mean M_t keeps the correction invariant to
 *       cross-session temperature/baseline drift and light vs heavy press depth)
 *   3. Scale into Milan Type-17's linear range and clamp to (100, 3800).
 * When no flat-field is loaded, passes the unmodified transposed frame through. */
static void prepare_live_64x80(const MilanCtx *ctx,
                               const uint16_t raw_80x64[MILAN17_PIXELS],
                               uint16_t out_64x80[MILAN17_PIXELS]) {
    uint16_t lv_t[MILAN17_PIXELS];
    transpose_raw_80x64_to_64x80(raw_80x64, lv_t);
    if (!ctx->has_ff) {
        memcpy(out_64x80, lv_t, sizeof(lv_t));
        return;
    }

    double dc[MILAN17_PIXELS];
    for (size_t p = 0; p < MILAN17_PIXELS; p++) {
        double raw_d = (double)ctx->bg_64x80[p] - (double)lv_t[p];
        dc[p] = raw_d - (ctx->ff_static[p] - ctx->ff_gm);
    }

    double m_sum = 0.0;
    size_t m_cnt = 0;
    for (size_t y = 8; y < 56; y++) {
        for (size_t x = 8; x < 72; x++) {
            m_sum += dc[y * MILAN17_COLS + x];
            m_cnt++;
        }
    }
    double m_t = m_sum / (double)m_cnt;

    for (size_t p = 0; p < MILAN17_PIXELS; p++) {
        double out_d = m_t + (dc[p] - m_t) * ctx->ff_gain[p];
        long v = lround((double)ctx->bg_64x80[p] - out_d * ctx->ff_scale);
        if (v < 101) v = 101;
        if (v > 3799) v = 3799;
        out_64x80[p] = (uint16_t)v;
    }
}

int milan_build_config(const uint8_t *otp64, size_t otp_len,
                       uint8_t out_cfg256[256],
                       uint16_t out_dach[4],
                       uint16_t out_dacl[4],
                       uint16_t *out_tcode,
                       int *out_valid) {
    GoodixOtpInfo info;
    memset(&info, 0, sizeof(info));
    bool parsed = false;
    if (otp64 && otp_len >= GOODIX_521D_OTP_LEN) {
        parsed = goodix_otp_parse_huhv(otp64, otp_len, &info);
    }
    goodix_build_gf5298_config(parsed ? &info : NULL, out_cfg256);
    if (out_dach) memcpy(out_dach, info.dac_h, sizeof(info.dac_h));
    if (out_dacl) memcpy(out_dacl, info.dac_l, sizeof(info.dac_l));
    if (out_tcode) *out_tcode = info.tcode;
    if (out_valid) *out_valid = (parsed && info.valid) ? 1 : 0;
    return 1;
}

MilanCtx *milan_ctx_new(uint16_t tcode, uint16_t dach0) {
    MilanCtx *ctx = (MilanCtx *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    goodix_dac_adjust_init(&ctx->dac,
                           GOODIX_SENSOR_GF5298_MILAN_HUHV,
                           2,
                           GOODIX_521D_WIDTH,
                           GOODIX_521D_HEIGHT,
                           tcode,
                           dach0);
    return ctx;
}

void milan_ctx_free(MilanCtx *ctx) {
    if (!ctx) return;
    volatile uint8_t *p = (volatile uint8_t *)ctx;
    for (size_t i = 0; i < sizeof(*ctx); i++) p[i] = 0;
    free(ctx);
}

int milan_set_base_frame(MilanCtx *ctx, const uint16_t *pixels, size_t npix) {
    if (!ctx || !pixels || npix != MILAN17_PIXELS) return 0;
    transpose_raw_80x64_to_64x80(pixels, ctx->bg_64x80);
    ctx->has_base = true;
    return 1;
}

/* Load a precomputed per-pixel silicon flat-field static map (64x80 f32 layout,
 * representing mean (base - live) per pixel across diverse touches) and derive
 * its smooth dome gain map. Pass scale <= 0 to use TX45_DIFF_SCALE (0.30). */
int milan_set_flatfield(MilanCtx *ctx, const float *static_64x80, size_t npix, float scale) {
    if (!ctx || !static_64x80 || npix != MILAN17_PIXELS) return 0;

    for (size_t p = 0; p < MILAN17_PIXELS; p++) {
        double v = (double)static_64x80[p];
        if (!isfinite(v) || v < -2000.0 || v > 4095.0) return 0;
        ctx->ff_static[p] = v;
    }

    double gs = 0.0;
    size_t gn = 0;
    for (size_t y = 8; y < 56; y++) {
        for (size_t x = 8; x < 72; x++) {
            gs += ctx->ff_static[y * MILAN17_COLS + x];
            gn++;
        }
    }
    double gm = gs / (double)gn;
    if (!isfinite(gm) || gm < 40.0 || gm > 2500.0) return 0;

    double dome[MILAN17_PIXELS];
    gauss_sep_64x80(ctx->ff_static, dome, TX45_DOME_SIGMA);

    ctx->ff_gm = gm;
    ctx->ff_scale = (scale > 0.0f && isfinite(scale)) ? (double)scale : TX45_DIFF_SCALE;
    for (size_t p = 0; p < MILAN17_PIXELS; p++) {
        double d = dome[p] > 20.0 ? dome[p] : 20.0;
        double g = gm / d;
        if (g < TX45_DOME_GAIN_MIN) g = TX45_DOME_GAIN_MIN;
        if (g > TX45_DOME_GAIN_MAX) g = TX45_DOME_GAIN_MAX;
        ctx->ff_gain[p] = g;
    }
    ctx->has_ff = true;
    return 1;
}

void milan_clear_flatfield(MilanCtx *ctx) {
    if (!ctx) return;
    memset(ctx->ff_static, 0, sizeof(ctx->ff_static));
    memset(ctx->ff_gain, 0, sizeof(ctx->ff_gain));
    ctx->ff_gm = 0.0;
    ctx->ff_scale = 1.0;
    ctx->has_ff = false;
}

int milan_dac_step(MilanCtx *ctx, const uint16_t *pixels, size_t npix,
                   int *out_delta, uint16_t *out_mean) {
    if (!ctx || !pixels || npix != MILAN17_PIXELS) return 0;
    GoodixRawFrame raw;
    raw.width = GOODIX_521D_WIDTH;
    raw.height = GOODIX_521D_HEIGHT;
    memcpy(raw.pixels, pixels, npix * sizeof(uint16_t));
    bool changed = goodix_dac_adjust_step(&ctx->dac, &raw);
    if (out_delta) *out_delta = (int)ctx->dac.dac_h_dynamic - (int)ctx->dac.dac_h_otp;
    if (out_mean) *out_mean = ctx->dac.press_mean;
    return changed ? 1 : 0;
}

int milan_dac_delta(const MilanCtx *ctx) {
    if (!ctx) return 0;
    return (int)ctx->dac.dac_h_dynamic - (int)ctx->dac.dac_h_otp;
}

void milan_dac_reset(MilanCtx *ctx) {
    if (!ctx) return;
    ctx->dac.dac_h_dynamic = (int16_t)ctx->dac.dac_h_otp;
    ctx->dac.adjust_count = 0;
    ctx->dac.dir = GOODIX_DAC_ADJUST_NONE;
}

/* Read the embedded Type-17 classification tag from preprocessed image[0..77]
 * (exact mirror of feature-object.c:20-21). Non-zero tag indicates a classified
 * wet/dry/partial frame that enrollment_insert and recognition reject as retry. */
static int read_image_tag(const uint8_t image[MILAN17_PIXELS]) {
    for (int i = 0; i < 72; i++) {
        if ((image[i] & 1u) != (uint8_t)(i & 1))
            return 0;
    }
    static const int modes[4] = {0, 1, 3, 2};
    int low = modes[(image[72] & 1u) | ((image[73] & 1u) << 1)];
    int high = ((image[75] & 1u) | ((image[76] & 1u) << 1) | ((image[77] & 1u) << 2)) << 8;
    return low + high;
}

int milan_eval_frame(MilanCtx *ctx, const uint16_t *pixels, size_t npix,
                     uint8_t *out_q, uint8_t *out_cov,
                     int *out_pre_rc, int *out_pre_status, int *out_tag) {
    if (!ctx || !ctx->has_base || !pixels || npix != MILAN17_PIXELS) return 0;
    uint16_t raw_t[MILAN17_PIXELS];
    prepare_live_64x80(ctx, pixels, raw_t);
    uint8_t img[MILAN17_PIXELS];
    int32_t res[3] = {0, 0, 0};
    int rc = gx_worker_preprocess(ctx->bg_64x80, raw_t, img, res);
    int tag = (rc == 0 && res[0] == 0) ? read_image_tag(img) : 0;
    if (out_pre_rc) *out_pre_rc = rc;
    if (out_pre_status) *out_pre_status = res[0];
    if (out_tag) *out_tag = tag;
    if (out_q) *out_q = (res[1] >= 0 && res[1] <= 100) ? (uint8_t)res[1] : 0;
    if (out_cov) *out_cov = (res[2] >= 0 && res[2] <= 100) ? (uint8_t)res[2] : 0;
    return (rc == 0 && res[0] == 0) ? 1 : 0;
}

MilanEnroll *milan_enroll_new(uint32_t target_samples) {
    if (target_samples == 0 || target_samples > 50) return NULL;
    MilanEnroll *en = (MilanEnroll *)calloc(1, sizeof(*en));
    if (!en) return NULL;
    en->sess = gx521d_enrollment_start(target_samples);
    if (!en->sess) {
        free(en);
        return NULL;
    }
    en->required = target_samples;
    return en;
}

void milan_enroll_free(MilanEnroll *en) {
    if (!en) return;
    if (en->sess) gx521d_enrollment_finish(en->sess);
    free(en);
}

int milan_enroll_add(MilanEnroll *en, MilanCtx *ctx,
                     const uint16_t *pixels, size_t npix,
                     uint8_t *out_q, uint8_t *out_cov, uint32_t *out_ov,
                     uint16_t *out_count, int *out_diag) {
    if (out_diag) *out_diag = 0;
    if (!en || !en->sess || !ctx || !ctx->has_base || !pixels || npix != MILAN17_PIXELS)
        return MILAN_ENROLL_ERROR;

    uint16_t raw_t[MILAN17_PIXELS];
    prepare_live_64x80(ctx, pixels, raw_t);
    uint8_t img[MILAN17_PIXELS];
    int32_t pre[3] = {0, 0, 0};
    int rc = gx_worker_preprocess(ctx->bg_64x80, raw_t, img, pre);
    int q = (pre[1] >= 0 && pre[1] <= 100) ? pre[1] : 0;
    int cov = (pre[2] >= 0 && pre[2] <= 100) ? pre[2] : 0;
    if (out_q) *out_q = (uint8_t)q;
    if (out_cov) *out_cov = (uint8_t)cov;
    if (out_ov) *out_ov = 0;
    if (out_count) *out_count = en->sess->accepted;

    if (rc != 0 || pre[0] != 0) {
        if (out_diag) *out_diag = pre[0] ? pre[0] : rc;
        return MILAN_ENROLL_RETRY_PREPROC;
    }

    int tag = read_image_tag(img);
    if (tag != 0) {
        /* Supported Type-17 enrollment path handles tag==0 only; treat classified
         * (wet/dry/partial) frames as a retry rather than a fatal error. */
        if (out_diag) *out_diag = tag;
        return MILAN_ENROLL_RETRY_PREPROC;
    }

    /* Standard Goodix Type-17 enrollment admission thresholds (matching bridge.py) */
    if (cov < 65)
        return MILAN_ENROLL_LOW_COVERAGE;
    if (q < 25)
        return MILAN_ENROLL_LOW_QUALITY;

    uint32_t status = 0;
    int32_t cq[2] = {0, 0};
    int add_rc = gx521d_enrollment_add(en->sess, img, q, cov, &status, cq);
    if (add_rc != 0) {
        if (out_diag) *out_diag = add_rc;
        return MILAN_ENROLL_RETRY_PREPROC;
    }

    if (status != 0) {
        if (out_diag) *out_diag = (int)status;
        return MILAN_ENROLL_LOW_QUALITY;
    }

    uint32_t ov = (en->sess->overlap > 0) ? (uint32_t)en->sess->overlap : 0;
    if (out_ov) *out_ov = ov;

    /* Exact Goodix Wbdi.dll Type-17 duplicate-area rollback rule */
    if (en->sess->overlap > 85 &&
        (en->sess->accepted < 6 || en->sess->previous_overlap > 75)) {
        if (gx521d_enrollment_delete_image(en->sess) != 0)
            return MILAN_ENROLL_ERROR;
        if (out_count) *out_count = en->sess->accepted;
        return MILAN_ENROLL_DUPLICATE_AREA;
    }

    if (out_count) *out_count = en->sess->accepted;
    return (en->sess->accepted >= en->required) ? MILAN_ENROLL_COMPLETED : MILAN_ENROLL_OK;
}

int milan_enroll_pack(MilanEnroll *en, uint8_t **out_buf, size_t *out_len) {
    if (!en || !en->sess || !en->sess->tpl || !out_buf || !out_len) return 0;
    *out_buf = NULL;
    *out_len = 0;

    uint8_t *buf = (uint8_t *)malloc(MILAN17_TEMPLATE_MAX);
    if (!buf) return 0;
    size_t n = gx521d_template_export(en->sess->tpl, buf, MILAN17_TEMPLATE_MAX);
    if (n < 15 || n > MILAN17_TEMPLATE_MAX) {
        free(buf);
        return 0;
    }
    *out_buf = buf;
    *out_len = n;
    return 1;
}

int milan_identify(MilanCtx *ctx,
                   const uint16_t *pixels, size_t npix,
                   const uint8_t *const *tpl_bufs,
                   const size_t *tpl_lens,
                   size_t num_tpls,
                   int allow_study,
                   MilanIdentifyOut *out,
                   uint8_t **out_updated_buf,
                   size_t *out_updated_len) {
    if (!ctx || !ctx->has_base || !pixels || npix != MILAN17_PIXELS ||
        !tpl_bufs || !tpl_lens || num_tpls == 0 || !out)
        return 0;

    memset(out, 0, sizeof(*out));
    out->matched_index = -1;
    out->study_selected = -1;
    if (out_updated_buf) *out_updated_buf = NULL;
    if (out_updated_len) *out_updated_len = 0;

    uint16_t raw_t[MILAN17_PIXELS];
    prepare_live_64x80(ctx, pixels, raw_t);
    uint8_t img[MILAN17_PIXELS];
    int32_t pre[3] = {0, 0, 0};
    int prc = gx_worker_preprocess(ctx->bg_64x80, raw_t, img, pre);
    out->pre_rc = prc;
    out->pre_status = pre[0];
    out->quality = (pre[1] >= 0 && pre[1] <= 100) ? (uint8_t)pre[1] : 0;
    out->coverage = (pre[2] >= 0 && pre[2] <= 100) ? (uint8_t)pre[2] : 0;

    if (prc != 0 || pre[0] != 0)
        return 2; /* preprocess retry */

    /* Goodix Type-17 flags:
     *   0 = study disabled
     *   2 = append-only study up to capacity (50 views), allow_replace=0 so
     *       original enrolled anchor views are never overwritten by drift. */
    int flags = allow_study ? 2 : 0;
    bool any_valid = false;
    bool any_retry = false;

    for (size_t i = 0; i < num_tpls; i++) {
        if (!tpl_bufs[i] || tpl_lens[i] < 15) continue;
        /* Load a fresh WorkerOwner per frame/template (matches release14/bridge.py) */
        void *owner = gx_worker_load(tpl_bufs[i], tpl_lens[i]);
        if (!owner) continue;

        int32_t ires[4] = {0, 0, 0, -1};
        int irc = gx_worker_identify(owner, img, (int)out->quality, (int)out->coverage, flags, ires);
        if (irc != 0) {
            gx_worker_delete(owner);
            continue;
        }

        if (ires[0] == 131) {
            /* Unsupported probe classification / zero features: retry boundary */
            any_retry = true;
            out->status = ires[0];
            out->decision = ires[1];
            out->study_selected = ires[3];
            gx_worker_delete(owner);
            continue;
        }

        any_valid = true;
        if (ires[0] == 0 && ires[1] > 0) {
            out->matched = 1;
            out->matched_index = (int32_t)i;
            out->status = ires[0];
            out->decision = ires[1];
            out->study_action = ires[2];
            out->study_selected = ires[3];

            if (allow_study && ires[2] > 0 && out_updated_buf && out_updated_len) {
                uint8_t *buf = (uint8_t *)malloc(MILAN17_TEMPLATE_MAX);
                if (buf) {
                    size_t n = gx_worker_export(owner, buf, MILAN17_TEMPLATE_MAX);
                    if (n >= 15 && n <= MILAN17_TEMPLATE_MAX) {
                        *out_updated_buf = buf;
                        *out_updated_len = n;
                        out->template_updated = 1;
                    } else {
                        free(buf);
                    }
                }
            }
            gx_worker_delete(owner);
            return 1;
        }

        /* Keep best non-match diagnostics */
        if (out->decision == 0 || ires[1] > out->decision) {
            out->status = ires[0];
            out->decision = ires[1];
            out->study_action = ires[2];
            out->study_selected = ires[3];
        }
        gx_worker_delete(owner);
    }

    if (!any_valid && any_retry)
        return 2; /* retry classified/empty frame */
    return any_valid ? 1 : 2;
}

int milan_template_valid(const uint8_t *buf, size_t len) {
    if (!buf || len < 15 || len > MILAN17_TEMPLATE_MAX) return 0;
    void *owner = gx_worker_load(buf, len);
    if (!owner) return 0;
    gx_worker_delete(owner);
    return 1;
}

void milan_free_buf(uint8_t *p) {
    free(p);
}
