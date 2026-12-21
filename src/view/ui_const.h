/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */



#pragma once

#include <cstdint>

namespace view {

// some font constants
constexpr const char* ICON_SIGN_OUT           = "\uE42A";
constexpr const char* ICON_TEXT_BOLD          = "\uE5BE";
constexpr const char* ICON_MOON               = "\uE330";
constexpr const char* ICON_SUN                = "\uE474";
constexpr const char* ICON_SQUARE_ARROW_LEFT  = "\uE074";
constexpr const char* ICON_SQUARE_ARROW_RIGHT = "\uE076";
constexpr const char* ICON_MINUS              = "\uE32A";
constexpr const char* ICON_PLUS               = "\uE3D4";
constexpr const char* ICON_INFO               = "\uE2CE";
constexpr const char* ICON_WIFI_NONE          = "\uE4F0";
constexpr const char* ICON_WIFI_LOW           = "\uE4EC";
constexpr const char* ICON_WIFI_MEDIUM        = "\uE4EE";
constexpr const char* ICON_WIFI_HIGH          = "\uE4EA";
constexpr const char* ICON_ETHERNET           = "\uEDDE";
constexpr const char* ICON_BAT_FULL           = "\uE7C4";
constexpr const char* ICON_BAT_HIGH           = "\uE7C2";
constexpr const char* ICON_BAT_MEDIUM         = "\uE7C0";
constexpr const char* ICON_BAT_LOW            = "\uE7BE";
constexpr const char* ICON_BAT_EMPTY          = "\uE7C6";
constexpr const char* ICON_BAT_CHARGING       = "\uE0BC";
constexpr const char* ICON_CARET_UP           = "\uE13C";
constexpr const char* ICON_CARET_DOWN         = "\uE136";
constexpr const char* ICON_CARET_LEFT         = "\uE138";
constexpr const char* ICON_CARET_RIGHT        = "\uE13A";

namespace color {

// Light mode keeps the template's Naive UI tokens, with the Store's blue.
namespace light {
constexpr uint32_t kPrimary      = 0x007aff;
constexpr uint32_t kInfo         = 0x007aff;
constexpr uint32_t kSuccess      = 0x18a058;
constexpr uint32_t kWarning      = 0xf0a020;
constexpr uint32_t kError        = 0xd03050;
constexpr uint32_t kBody         = 0xffffff;
constexpr uint32_t kCard         = 0xffffff;
constexpr uint32_t kAction       = 0xfafafc;
constexpr uint32_t kButton       = 0xf5f5f5;
constexpr uint32_t kBorder       = 0xe0e0e6;
constexpr uint32_t kTextPrimary  = 0x1f2225;
constexpr uint32_t kTextDisabled = 0x8e8e93;
constexpr uint32_t kKeycap       = 0xc7c7cc;
} // namespace light

namespace dark {
// The Store's dark colours (Apple's dark system palette on a near-black page).
constexpr uint32_t kPrimary      = 0x0a84ff; // system blue: focus, progress
constexpr uint32_t kInfo         = 0x0a84ff;
constexpr uint32_t kSuccess      = 0x30d158;
constexpr uint32_t kWarning      = 0xff9f0a;
constexpr uint32_t kError        = 0xff453a;
constexpr uint32_t kBody         = 0x081010; // page background
constexpr uint32_t kCard         = 0x081010;
constexpr uint32_t kAction       = 0x000000; // top bar
constexpr uint32_t kButton       = 0x1c1c1e; // grouped card
constexpr uint32_t kBorder       = 0x3a3a3c; // card outline, progress track
constexpr uint32_t kTextPrimary  = 0xffffff;
constexpr uint32_t kTextDisabled = 0x8e8e93; // secondary text
constexpr uint32_t kKeycap       = 0x48484a;
} // namespace dark

} // namespace color

} // namespace view
