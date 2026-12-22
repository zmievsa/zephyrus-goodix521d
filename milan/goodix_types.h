#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* USB IDs from WbdiUsb.inf */
#define GOODIX_USB_VID          0x27C6
#define GOODIX_USB_PID_521D     0x521D
#define GOODIX_USB_PID_501D     0x501D
#define GOODIX_USB_INTERFACE    0
#define GOODIX_USB_EP_OUT       0x01
#define GOODIX_USB_EP_IN        0x83
#define GOODIX_USB_PACKET_SIZE  64

/* Milan sensor types from Wbdi.dll & GoodixEngineAdapter.dll */
typedef enum {
    GOODIX_SENSOR_GF3208_MILAN_F    = 0,
    GOODIX_SENSOR_GF3206_MILAN_L    = 2,
    GOODIX_SENSOR_GF3288_MILAN_H    = 3,
    GOODIX_SENSOR_GF5288_MILAN_FNHV = 9,
    GOODIX_SENSOR_GF3258_MILAN_FN   = 10,
    GOODIX_SENSOR_GF3268_MILAN_G    = 11,
    GOODIX_SENSOR_GF5298_MILAN_HUHV = 12,
} GoodixSensorType;

/* Chip IDs read from sensor register 0x0000 (Wbdi.dll sensor table) */
#define GOODIX_CHIP_ID_GF3208   0x2202
#define GOODIX_CHIP_ID_GF3288   0x2205
#define GOODIX_CHIP_ID_GF3206   0x2208
#define GOODIX_CHIP_ID_GF5288   0x220C
#define GOODIX_CHIP_ID_GF3258   0x220D
#define GOODIX_CHIP_ID_GF5298   0x220F

/* GF5298 (27c6:521d) geometry */
#define GOODIX_521D_WIDTH       64
#define GOODIX_521D_HEIGHT      80
#define GOODIX_521D_PIXELS      (GOODIX_521D_WIDTH * GOODIX_521D_HEIGHT)
#define GOODIX_521D_PACKED_LEN  ((GOODIX_521D_PIXELS / 4) * 6) /* 7680 bytes */
#define GOODIX_521D_OTP_LEN     64
#define GOODIX_521D_CFG_LEN     256
#define GOODIX_521D_FDT_AREAS   12
#define GOODIX_521D_FDT_LEN     (GOODIX_521D_FDT_AREAS * 2)    /* 24 bytes */
#define GOODIX_MAX_PIXELS       19600                          /* 0x9920 / 2 */

/* Algorithm config table (GoodixEngineAdapter.dll @ 0x1800ea010) */
typedef struct {
    GoodixSensorType sensor_type;
    uint16_t width;
    uint16_t height;
    uint8_t  chip_code;          /* PPLIB chip code (17 for GF5298) */
    uint8_t  is_enable_liveness;
    uint8_t  is_enable_study;
    uint32_t max_templates;      /* 50 for GF5298, 40 for Milan F */
    uint32_t general_samples;    /* 18 for GF5298, 12 for Milan F */
    uint32_t center_samples;     /* 7 for GF5298 */
    uint32_t edge_samples;       /* 11 for GF5298 */
    uint32_t min_image_coverage; /* 25 */
    uint32_t min_image_quality;  /* 65 */
    uint32_t max_overlay_ratio;  /* 85 for GF5298 */
    uint32_t max_preoverlay_ratio; /* 75 for GF5298 */
    uint32_t base_threshold;     /* 800 for GF5298 */
} GoodixAlgConfig;

/* Parsed OTP details from _MilanHvSerHuGetTcodeAndDiffFromOtp / Delta / Offset */
typedef struct {
    bool     valid;
    uint8_t  raw[GOODIX_521D_OTP_LEN];
    size_t   raw_len;
    uint16_t tcode;
    uint16_t fdt_tcode;
    uint16_t diff;
    uint16_t touch_diff;
    uint16_t delta_down;
    uint16_t delta_up;
    uint16_t delta_img;
    uint16_t delta_nav;
    uint8_t  fdt_offset;
    uint8_t  tx_hv_flag;
    uint16_t dac_h[4];
    uint16_t dac_l[4];
} GoodixOtpInfo;

/* Image container matching GoodixEngineAdapter conventions */
typedef struct {
    uint16_t width;
    uint16_t height;
    uint8_t  quality;            /* 0..100 */
    uint8_t  coverage;           /* 0..100 */
    uint8_t  pixels[GOODIX_MAX_PIXELS];
} GoodixImage8;

typedef struct {
    uint16_t width;
    uint16_t height;
    uint16_t pixels[GOODIX_MAX_PIXELS]; /* 12-bit values 0..4095 */
} GoodixRawFrame;

static inline GoodixAlgConfig goodix_alg_config_for_sensor(GoodixSensorType type) {
    GoodixAlgConfig cfg = {0};
    cfg.sensor_type = type;
    cfg.is_enable_liveness = 0;
    cfg.is_enable_study = 1;
    cfg.min_image_coverage = 25;
    cfg.min_image_quality = 65;

    switch (type) {
    case GOODIX_SENSOR_GF5298_MILAN_HUHV:
        cfg.width = 64;
        cfg.height = 80;
        cfg.chip_code = 17;
        cfg.max_templates = 50;
        cfg.general_samples = 18;
        cfg.center_samples = 7;
        cfg.edge_samples = 11;
        cfg.max_overlay_ratio = 85;
        cfg.max_preoverlay_ratio = 75;
        cfg.base_threshold = 800;
        break;
    case GOODIX_SENSOR_GF5288_MILAN_FNHV:
        cfg.width = 88;
        cfg.height = 108;
        cfg.chip_code = 12;
        cfg.max_templates = 40;
        cfg.general_samples = 12;
        cfg.center_samples = 4;
        cfg.edge_samples = 8;
        cfg.max_overlay_ratio = 100;
        cfg.max_preoverlay_ratio = 100;
        cfg.base_threshold = 800;
        break;
    case GOODIX_SENSOR_GF3258_MILAN_FN:
        cfg.width = 64;
        cfg.height = 80;
        cfg.chip_code = 10;
        cfg.max_templates = 40;
        cfg.general_samples = 12;
        cfg.center_samples = 4;
        cfg.edge_samples = 8;
        cfg.max_overlay_ratio = 100;
        cfg.max_preoverlay_ratio = 100;
        cfg.base_threshold = 800;
        break;
    case GOODIX_SENSOR_GF3208_MILAN_F:
    case GOODIX_SENSOR_GF3206_MILAN_L:
    case GOODIX_SENSOR_GF3288_MILAN_H:
    case GOODIX_SENSOR_GF3268_MILAN_G:
    default:
        cfg.width = 64;
        cfg.height = 80;
        cfg.chip_code = 17;
        cfg.max_templates = 50;
        cfg.general_samples = 18;
        cfg.center_samples = 7;
        cfg.edge_samples = 11;
        cfg.max_overlay_ratio = 85;
        cfg.max_preoverlay_ratio = 75;
        cfg.base_threshold = 800;
        break;
    }
    return cfg;
}

#ifdef __cplusplus
}
#endif
