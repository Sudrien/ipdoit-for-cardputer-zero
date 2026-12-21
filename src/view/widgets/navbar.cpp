/*
 * SPDX-FileCopyrightText: 2026 M5Stack Technology CO LTD
 *
 * SPDX-License-Identifier: MIT
 */

#include "navbar.h"

#include "asset_manager.h"
#include "bindings.h"
#include "i18n.h"
#include "linux_input.h"
#include "theme.h"

#include <string>

namespace view::widgets {
namespace {

// The keys' centres in screen pixels, 4 to 8 (the template's, for its icons).
constexpr int32_t kButtonWidth = 54;
constexpr std::array<int32_t, 5> kKeyCentreX = {54, 109, 162, 213, 266};

// A word, and the key it stands for: 4 to 8 press that key for the page.
struct Key {
    const char* word{nullptr};
    uint32_t sends{0};
};

struct Bar {
    std::array<Key, 5> keys{};
    const char* note_key{nullptr}; // what a key says it does, where digits are text
    const char* note{nullptr};
};

// 4 and 5 are pages on the main pages (1 to 5), so the words are on 6 to 8.
Bar bar_for(viewmodel::BaseViewModel& vm) {
    switch (vm.current_page()) {
        case model::AppPage::Password:
            return {{}, "ENTER", "Unlock"};
        case model::AppPage::Status:
            return {{{{}, {}, {"on/off", 'e'}, {"whitelist", 'w'}, {"undo", 'u'}}}};
        case model::AppPage::Rules:
            return {{{{}, {}, {"delete", 'd'}, {"type", 't'}, {"add", LV_KEY_ENTER}}}};
        case model::AppPage::Ports:
            return {{{{}, {}, {}, {"undo", 'u'}, {"toggle", LV_KEY_ENTER}}}};
        case model::AppPage::Networks:
            return {{{{}, {}, {}, {}, {"toggle", LV_KEY_ENTER}}}};
        case model::AppPage::Log:
            return {{{{}, {}, {"ufw log", 'l'}, {"filter", LV_KEY_NEXT}, {"details", LV_KEY_ENTER}}}};
        case model::AppPage::AddRule:
            if (vm.form_field_editable(vm.form_field())) {
                return {{}, "ENTER", "Check"};
            }
            return {{{{}, {}, {}, {"change", LV_KEY_NEXT}, {"check", LV_KEY_ENTER}}}};
        case model::AppPage::FreeForm:
            return {{}, "ENTER", "Check"};
        case model::AppPage::Confirm:
            return {{{{}, {}, {}, {}, {"apply", LV_KEY_ENTER}}}};
        case model::AppPage::Message:
            return {{{{}, {}, {}, {}, {"back", LV_KEY_ENTER}}}};
    }
    return {};
}

} // namespace

NavBar::NavBar(lv_obj_t* parent, viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseWidgets(parent), view_model_(view_model), assets_(assets) {}

NavBar::~NavBar() {
    for (std::size_t i = 0; i < buttons_.size(); ++i) {
        if (buttons_[i]) {
            platform::unregister_nav_button(i, buttons_[i]->root());
        }
    }
    // the observers are bound to core_obj_ and go with it
}

void NavBar::build() {
    if (core_obj_) {
        return;
    }

    core_obj_ = lv_obj_create(parent_);
    lv_obj_remove_style_all(core_obj_);
    lv_obj_set_size(core_obj_, LV_PCT(100), kNavBarHeight);
    lv_obj_align(core_obj_, LV_ALIGN_BOTTOM_MID, 0, 0);
    lv_obj_clear_flag(core_obj_, LV_OBJ_FLAG_SCROLLABLE);
    reactive::bind_theme(core_obj_, view_model_.dark_mode_subject(), reactive::ThemeRole::Surface);

    const lv_font_t* font = assets_.load_standard_font(12, app::StandardFontWeight::Regular);
    if (!font) {
        font = &lv_font_montserrat_12;
    }

    for (std::size_t i = 0; i < buttons_.size(); ++i) {
        buttons_[i] = std::make_unique<IconButton>(core_obj_, view_model_, kButtonWidth, kNavBarHeight, "", font,
                                                   view::palette(false).text, view::palette(true).text,
                                                   clicked_cb, this, true);
        buttons_[i]->build();
        buttons_[i]->fit_label();
        lv_obj_align(buttons_[i]->root(), LV_ALIGN_LEFT_MID, kKeyCentreX[i] - kButtonWidth / 2, 0);
        // Not in the simulator's key group: there ENTER, let go, would click
        // the focused one, after the page has already had the key.
        lv_group_remove_obj(buttons_[i]->root());
        platform::register_nav_button(i, buttons_[i]->root());
    }

    note_ = lv_label_create(core_obj_);
    lv_obj_set_style_text_font(note_, font, 0);
    lv_obj_center(note_);

    reactive::observe_obj(core_obj_, view_model_.current_page_subject(), update_cb, this);
    reactive::observe_obj(core_obj_, view_model_.revision_subject(), update_cb, this);
    reactive::observe_obj(core_obj_, view_model_.dark_mode_subject(), update_cb, this);
    update_keys();
}

void NavBar::update_keys() {
    const auto bar = bar_for(view_model_);
    for (std::size_t i = 0; i < buttons_.size(); ++i) {
        const auto& key = bar.keys[i];
        sends_[i] = key.sends;
        buttons_[i]->set_text(key.word ? i18n::tr(key.word) : "");
        buttons_[i]->set_enabled(key.word != nullptr);
    }

    std::string note;
    if (bar.note) {
        note = bar.note_key ? std::string(bar.note_key) + "  " : "";
        note += i18n::tr(bar.note);
    }
    lv_label_set_text(note_, note.c_str());
    lv_obj_set_style_text_color(note_, view::palette(view_model_.is_dark_mode()).text_disabled, 0);
}

void NavBar::clicked_cb(lv_event_t* event) {
    auto* nav_bar = static_cast<NavBar*>(lv_event_get_user_data(event));
    const auto* target = lv_event_get_target_obj(event);
    for (std::size_t i = 0; i < nav_bar->buttons_.size(); ++i) {
        if (nav_bar->buttons_[i]->root() == target && nav_bar->sends_[i]) {
            platform::press_key(nav_bar->sends_[i]); // may leave the page, and this with it
            return;
        }
    }
}

void NavBar::update_cb(lv_observer_t* observer, lv_subject_t*) {
    auto* nav_bar = static_cast<NavBar*>(lv_observer_get_user_data(observer));
    if (nav_bar) {
        nav_bar->update_keys();
    }
}

} // namespace view::widgets
