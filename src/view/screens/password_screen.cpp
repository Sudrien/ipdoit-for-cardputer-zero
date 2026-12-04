/*
 * SPDX-License-Identifier: MIT
 */

#include "ipdoit_screens.h"

#include "i18n.h"
#include "screen_style.h"

namespace screen {

namespace {

// Show the grey placeholder only while nothing has been typed.
void placeholder_observer(lv_observer_t* observer, lv_subject_t* subject) {
    auto* placeholder = lv_observer_get_target_obj(observer);
    const char* mask = lv_subject_get_string(subject);
    if (mask && mask[0] != '\0') {
        lv_obj_add_flag(placeholder, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_remove_flag(placeholder, LV_OBJ_FLAG_HIDDEN);
    }
}

} // namespace

PasswordScreen::PasswordScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

// Laid out like the Store's text entry page (search, share code): an upper-case
// title in the accent colour with a small tag on the right, a centred prompt, a
// tall field outlined in the accent colour with large centred text, and a grey
// note under it. The key hints stay in the bottom bar.
void PasswordScreen::build_content(lv_obj_t* content) {
    using style::Accent;
    auto* dark = view_model().dark_mode_subject();

    auto* title = style::label(content, dark, style::font(assets(), 14, true), i18n::tr("SUDO"));
    style::accent(title, dark, Accent::Part::Text, Accent::Tone::Primary);
    lv_obj_set_width(title, 210);
    lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(title, 10, 7);

    auto* tag = style::label(content, dark, style::font(assets(), 10), i18n::tr("PASSWORD"));
    style::accent(tag, dark, Accent::Part::Text, Accent::Tone::Muted);
    lv_obj_set_width(tag, 90);
    lv_obj_set_style_text_align(tag, LV_TEXT_ALIGN_RIGHT, 0);
    lv_label_set_long_mode(tag, LV_LABEL_LONG_DOT);
    lv_obj_set_pos(tag, 220, 9);

    auto* prompt = style::label(content, dark, style::font(assets(), 12, true));
    reactive::bind_label_text(prompt, view_model().password_message_subject());
    style::accent(prompt, dark, Accent::Part::Text, Accent::Tone::Primary);
    lv_obj_set_width(prompt, 260);
    lv_obj_set_style_text_align(prompt, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(prompt, LV_LABEL_LONG_DOT);
    lv_obj_align(prompt, LV_ALIGN_TOP_MID, 0, 29);

    auto* field = style::box(content);
    lv_obj_set_size(field, 220, 43);
    lv_obj_align(field, LV_ALIGN_TOP_MID, 0, 47);
    lv_obj_set_style_bg_opa(field, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(field, 2, 0);
    lv_obj_set_style_radius(field, 3, 0);
    lv_obj_set_style_pad_hor(field, 10, 0);
    style::accent(field, dark, Accent::Part::Bg, Accent::Tone::Card);
    style::accent(field, dark, Accent::Part::Border, Accent::Tone::Primary);

    auto* placeholder = style::label(field, dark, style::font(assets(), 20, true), i18n::tr("password"));
    style::accent(placeholder, dark, Accent::Part::Text, Accent::Tone::Muted);
    lv_obj_center(placeholder);
    reactive::observe_obj(placeholder, view_model().password_mask_subject(), placeholder_observer, nullptr);

    auto* mask = style::label(field, dark, style::font(assets(), 20, true));
    reactive::bind_label_text(mask, view_model().password_mask_subject());
    lv_obj_set_width(mask, LV_PCT(100));
    lv_obj_set_style_text_align(mask, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(mask, LV_LABEL_LONG_CLIP);
    lv_obj_align(mask, LV_ALIGN_CENTER, 0, 4); // '*' sits high; nudge it to the middle

    auto* note = style::label(content, dark, style::font(assets(), 10),
                              i18n::tr("Kept in memory only, never saved."));
    style::accent(note, dark, Accent::Part::Text, Accent::Tone::Muted);
    lv_obj_set_width(note, 300);
    lv_obj_set_style_text_align(note, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(note, LV_LABEL_LONG_DOT);
    lv_obj_align(note, LV_ALIGN_TOP_MID, 0, 98);
}
bool PasswordScreen::handle_key(uint32_t key) {
    auto& vm = view_model();
    switch (key) {
        case LV_KEY_ESC:
            vm.back();
            return true;
        case LV_KEY_ENTER:
            vm.password_submit();
            return true;
        case LV_KEY_BACKSPACE:
            vm.password_backspace();
            return true;
        default:
            break;
    }
    if (key >= 32 && key <= 126) {
        vm.password_append(static_cast<char>(key));
        return true;
    }
    return false;
}

} // namespace screen
