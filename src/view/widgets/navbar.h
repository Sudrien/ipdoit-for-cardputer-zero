/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_widget.h"
#include "base_viewmodel.h"
#include "icon_button.h"

#include <array>
#include <memory>

namespace app {
class AssetManager;
}

namespace view::widgets {

// Bottom row: a word over each of the keys 4 to 8 that does something on this
// page, as Errant Moving Map's. The arrows are in the title bar, and ESC has no
// word. Where letters are typed the digits are text, and a note says what
// ENTER does instead.
class NavBar : public BaseWidgets {
public:
    NavBar(lv_obj_t* parent, viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~NavBar() override;

    void build() override;

private:
    static constexpr std::size_t kKeys = 5;

    void update_keys();
    static void update_cb(lv_observer_t* observer, lv_subject_t* subject);
    static void clicked_cb(lv_event_t* event);

    viewmodel::BaseViewModel& view_model_;
    app::AssetManager& assets_;
    std::array<std::unique_ptr<IconButton>, kKeys> buttons_;
    std::array<uint32_t, kKeys> sends_{};
    lv_obj_t* note_{nullptr};
};

} // namespace view::widgets
