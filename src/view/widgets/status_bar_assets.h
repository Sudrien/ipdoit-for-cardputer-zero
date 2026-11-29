/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

// The launcher's top-bar artwork (cp0_lvgl), so the header matches the Store.

#pragma once

#include "lvgl.h"

#ifdef __cplusplus
extern "C" {
#endif

extern const lv_image_dsc_t updoit_status_time_background;    // 40x16
extern const lv_image_dsc_t updoit_status_battery_background; // 36x16
extern const lv_image_dsc_t updoit_status_ethernet;           // 28x14

#ifdef __cplusplus
}
#endif
