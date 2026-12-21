/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_widget.h"
#include "base_viewmodel.h"

namespace app {
class AssetManager;
}

namespace view::widgets {

// The launcher's standard top bar, as the Store draws it: a yellow page title,
// then a blinking green SYNC while the network is in use, wifi bars, the time
// and the battery.
class TitleBar : public BaseWidgets {
public:
    TitleBar(lv_obj_t* parent, viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~TitleBar() override;

    void build() override;

private:
    void refresh_arrows();
    void fit_title();
    static void arrows_cb(lv_observer_t* observer, lv_subject_t* subject);
    void refresh_time();
    void refresh_device_status();
    void refresh_sync(uint32_t now);
    static void refresh_timer_cb(lv_timer_t* timer);
    static void sync_timer_cb(lv_timer_t* timer);

    viewmodel::BaseViewModel& view_model_;
    app::AssetManager& assets_;
    lv_obj_t* title_label_{nullptr};
    lv_obj_t* arrows_label_{nullptr};
    lv_obj_t* sync_label_{nullptr};
    lv_obj_t* network_{nullptr};
    lv_obj_t* ethernet_image_{nullptr};
    lv_obj_t* wifi_panel_{nullptr};
    lv_obj_t* wifi_bars_[4]{};
    lv_obj_t* time_label_{nullptr};
    lv_obj_t* battery_label_{nullptr};
    lv_timer_t* refresh_timer_{nullptr};
    lv_timer_t* sync_timer_{nullptr};
    uint32_t refresh_tick_{0};
    uint32_t sync_ended_tick_{0};
    bool sync_was_active_{false};
};

} // namespace view::widgets
