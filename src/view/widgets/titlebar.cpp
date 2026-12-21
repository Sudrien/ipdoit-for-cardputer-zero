/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "titlebar.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <ctime>
#include <string>

#include "asset_manager.h"
#include "bindings.h"
#include "device_status.h"
#include "status_bar_assets.h"
#include "theme.h"
#include "ui_const.h"

namespace view::widgets {
namespace {

// Values from cp0_lvgl's UIAppTopBar and the Store's SYNC component.
constexpr uint32_t kTitleColor      = 0xCCAA00;
constexpr uint32_t kArrowColor      = 0xFF3333; // the red they are printed in, as Errant Moving Map's
constexpr int32_t kArrowGap         = 6;
constexpr uint32_t kSyncColor       = 0x33CC33;
constexpr uint32_t kWifiOnColor     = 0x33CC33;
constexpr uint32_t kWifiOffColor    = 0x4D4D4D;
constexpr uint32_t kChargingColor   = 0xFFF2A8;
constexpr uint32_t kSyncFrameMs     = 200;  // 2 frames bright, 2 dim
constexpr uint32_t kSyncLingerMs    = 1000; // stays up briefly after the transfer ends
constexpr uint32_t kDeviceRefreshTicks = 5;

lv_obj_t* plain_box(lv_obj_t* parent, int32_t w, int32_t h) {
    auto* obj = lv_obj_create(parent);
    lv_obj_remove_style_all(obj);
    lv_obj_set_size(obj, w, h);
    lv_obj_clear_flag(obj, static_cast<lv_obj_flag_t>(LV_OBJ_FLAG_CLICKABLE | LV_OBJ_FLAG_SCROLLABLE));
    return obj;
}

// A 16 px pill drawn from the launcher's artwork, with a centred white label.
lv_obj_t* status_pill(lv_obj_t* parent, int32_t width, const lv_image_dsc_t* background) {
    auto* pill = plain_box(parent, width, 16);
    lv_obj_set_style_bg_image_src(pill, background, 0);
    auto* label = lv_label_create(pill);
    lv_obj_center(label);
    lv_obj_set_style_text_color(label, lv_color_hex(0xFFFFFF), 0);
    lv_obj_set_style_text_font(label, &lv_font_montserrat_14, 0);
    lv_label_set_text(label, "--");
    return label;
}

void set_visible(lv_obj_t* obj, bool visible) {
    if (visible) {
        lv_obj_remove_flag(obj, LV_OBJ_FLAG_HIDDEN);
    }
    else {
        lv_obj_add_flag(obj, LV_OBJ_FLAG_HIDDEN);
    }
}

// The arrows that work on this page without Fn: F X Z C are up, down, left and
// right where these show. Left and right are the page before and after. Where
// letters are typed none do.
std::string arrows_for(viewmodel::BaseViewModel& vm) {
    const std::string up_down = std::string(ICON_CARET_UP) + ICON_CARET_DOWN;
    switch (vm.current_page()) {
        case model::AppPage::Status:
            return std::string(ICON_CARET_LEFT) + ICON_CARET_RIGHT;
        case model::AppPage::Rules:
        case model::AppPage::Ports:
        case model::AppPage::Networks:
        case model::AppPage::Log:
            return ICON_CARET_LEFT + up_down + ICON_CARET_RIGHT;
        case model::AppPage::AddRule:
            return vm.form_field_editable(vm.form_field()) ? std::string()
                                                           : ICON_CARET_LEFT + up_down + ICON_CARET_RIGHT;
        case model::AppPage::Confirm:
        case model::AppPage::Message:
            return up_down;
        default:
            return {};
    }
}

} // namespace

TitleBar::TitleBar(lv_obj_t* parent, viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseWidgets(parent), view_model_(view_model), assets_(assets) {}

TitleBar::~TitleBar() {
    if (refresh_timer_) {
        lv_timer_delete(refresh_timer_);
        refresh_timer_ = nullptr;
    }
    if (sync_timer_) {
        lv_timer_delete(sync_timer_);
        sync_timer_ = nullptr;
    }
}

void TitleBar::build() {
    if (core_obj_) {
        return;
    }

    core_obj_ = plain_box(parent_, kScreenWidth, kTitleBarHeight);
    lv_obj_align(core_obj_, LV_ALIGN_TOP_MID, 0, 0);
    lv_obj_set_style_bg_color(core_obj_, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(core_obj_, LV_OPA_COVER, 0);
    lv_obj_set_flex_flow(core_obj_, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(core_obj_, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_hor(core_obj_, 5, 0);
    lv_obj_set_style_pad_column(core_obj_, 4, 0);

    auto* title_box = plain_box(core_obj_, 0, 16);
    lv_obj_set_flex_grow(title_box, 1);
    lv_obj_set_flex_flow(title_box, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(title_box, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(title_box, kArrowGap, 0);
    auto* title = lv_label_create(title_box);
    lv_obj_set_height(title, LV_PCT(100));
    lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
    const lv_font_t* title_font = assets_.load_standard_font(14, app::StandardFontWeight::Regular);
    lv_obj_set_style_text_font(title, title_font ? title_font : &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_color(title, lv_color_hex(kTitleColor), 0);
    lv_label_bind_text(title, view_model_.title_subject(), nullptr);
    title_label_ = title;

    arrows_label_ = lv_label_create(title_box);
    if (const lv_font_t* arrow_font = assets_.load_font("Phosphor-Fill.ttf", 12)) {
        lv_obj_set_style_text_font(arrows_label_, arrow_font, 0);
    }
    lv_obj_set_style_text_color(arrows_label_, lv_color_hex(kArrowColor), 0);

    auto* sync_box = plain_box(core_obj_, 24, 12);
    sync_label_ = lv_label_create(sync_box);
    lv_obj_set_size(sync_label_, LV_PCT(100), LV_PCT(100));
    lv_label_set_text(sync_label_, "SYNC");
    lv_obj_set_style_text_font(sync_label_, &lv_font_montserrat_10, 0);
    lv_obj_set_style_text_color(sync_label_, lv_color_hex(kSyncColor), 0);
    lv_obj_set_style_text_align(sync_label_, LV_TEXT_ALIGN_CENTER, 0);
    set_visible(sync_box, false);

    network_ = plain_box(core_obj_, 28, 15);
    lv_obj_set_flex_flow(network_, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(network_, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_END, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(network_, 4, 0);
    ethernet_image_ = lv_image_create(network_);
    lv_image_set_src(ethernet_image_, &updoit_status_ethernet);
    wifi_panel_ = plain_box(network_, 22, 15);
    static constexpr int kHeights[] = {6, 9, 12, 15};
    for (int i = 0; i < 4; ++i) {
        auto* bar = plain_box(wifi_panel_, 4, kHeights[i]);
        lv_obj_set_pos(bar, i * 6, 15 - kHeights[i]);
        lv_obj_set_style_radius(bar, 2, 0);
        lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
        lv_obj_set_style_bg_color(bar, lv_color_hex(kWifiOffColor), 0);
        wifi_bars_[i] = bar;
    }
    set_visible(network_, false);

    time_label_ = status_pill(core_obj_, 40, &updoit_status_time_background);
    battery_label_ = status_pill(core_obj_, 36, &updoit_status_battery_background);

    refresh_time();
    refresh_device_status();
    refresh_sync(lv_tick_get());
    reactive::observe_obj(core_obj_, view_model_.current_page_subject(), arrows_cb, this);
    reactive::observe_obj(core_obj_, view_model_.revision_subject(), arrows_cb, this);
    refresh_arrows();
    refresh_timer_ = lv_timer_create(refresh_timer_cb, 1000, this);
    sync_timer_ = lv_timer_create(sync_timer_cb, kSyncFrameMs, this);
}

void TitleBar::refresh_arrows() {
    const auto arrows = arrows_for(view_model_);
    if (arrows != lv_label_get_text(arrows_label_)) {
        lv_label_set_text(arrows_label_, arrows.c_str());
    }
    set_visible(arrows_label_, !arrows.empty());
    fit_title();
}

// The title gives way to the arrows and the status, not the other way round.
void TitleBar::fit_title() {
    lv_obj_update_layout(core_obj_);
    const bool arrows = !lv_obj_has_flag(arrows_label_, LV_OBJ_FLAG_HIDDEN);
    const int32_t room = lv_obj_get_content_width(lv_obj_get_parent(title_label_)) -
                         (arrows ? lv_obj_get_width(arrows_label_) + kArrowGap : 0);
    lv_point_t size;
    lv_text_get_size(&size, lv_subject_get_string(view_model_.title_subject()),
                     lv_obj_get_style_text_font(title_label_, LV_PART_MAIN), 0, 0, LV_COORD_MAX,
                     LV_TEXT_FLAG_NONE);
    lv_obj_set_width(title_label_, std::clamp<int32_t>(size.x, 0, std::max<int32_t>(room, 0)));
}

void TitleBar::arrows_cb(lv_observer_t* observer, lv_subject_t*) {
    auto* title_bar = static_cast<TitleBar*>(lv_observer_get_user_data(observer));
    if (title_bar) {
        title_bar->refresh_arrows();
    }
}

void TitleBar::refresh_time() {
    const std::time_t now = std::time(nullptr);
    std::tm local_time{};
#if defined(_WIN32)
    localtime_s(&local_time, &now);
#else
    localtime_r(&now, &local_time);
#endif
    std::array<char, 6> text{};
    std::strftime(text.data(), text.size(), "%H:%M", &local_time);
    lv_label_set_text(time_label_, text.data());
}

void TitleBar::refresh_device_status() {
    const auto status = platform::read_device_status();

    static constexpr int kThresholds[] = {1, 30, 60, 80};
    for (int i = 0; i < 4; ++i) {
        const bool lit = status.wifi_connected && status.wifi_strength_percent >= kThresholds[i];
        lv_obj_set_style_bg_color(wifi_bars_[i], lv_color_hex(lit ? kWifiOnColor : kWifiOffColor), 0);
    }
    set_visible(ethernet_image_, status.ethernet_connected);
    set_visible(wifi_panel_, status.wifi_connected);
    lv_obj_set_width(network_, status.ethernet_connected && status.wifi_connected ? 54
                               : status.ethernet_connected                        ? 28
                                                                                  : 22);
    set_visible(network_, status.wifi_connected || status.ethernet_connected);

    if (status.battery_present && status.battery_percent >= 0) {
        std::array<char, 6> percent{};
        std::snprintf(percent.data(), percent.size(), "%d%%", std::clamp(status.battery_percent, 0, 100));
        lv_label_set_text(battery_label_, percent.data());
    }
    else {
        lv_label_set_text(battery_label_, "--");
    }
    lv_obj_set_style_text_color(battery_label_,
                                lv_color_hex(status.battery_charging ? kChargingColor : 0xFFFFFF), 0);
}

void TitleBar::refresh_sync(uint32_t now) {
    const bool active = lv_subject_get_int(view_model_.syncing_subject()) != 0;
    if (sync_was_active_ && !active) {
        sync_ended_tick_ = now;
    }
    sync_was_active_ = active;
    const bool shown = active || (sync_ended_tick_ != 0 && lv_tick_diff(now, sync_ended_tick_) < kSyncLingerMs);
    set_visible(lv_obj_get_parent(sync_label_), shown);
    lv_obj_set_style_text_opa(sync_label_, shown && (now / kSyncFrameMs) % 4 < 2 ? LV_OPA_COVER : 90, 0);
}

void TitleBar::refresh_timer_cb(lv_timer_t* timer) {
    auto* title_bar = static_cast<TitleBar*>(lv_timer_get_user_data(timer));
    if (!title_bar) {
        return;
    }
    title_bar->refresh_time();
    title_bar->fit_title(); // the status beside it comes and goes
    if (++title_bar->refresh_tick_ >= kDeviceRefreshTicks) {
        title_bar->refresh_tick_ = 0;
        title_bar->refresh_device_status();
    }
}

void TitleBar::sync_timer_cb(lv_timer_t* timer) {
    auto* title_bar = static_cast<TitleBar*>(lv_timer_get_user_data(timer));
    if (title_bar) {
        title_bar->refresh_sync(lv_tick_get());
    }
}

} // namespace view::widgets
