/*
 * arrow.h -- the keyboard's arrows as they are printed on it, filled and red,
 * beside a value that left and right change. Defeatist Music Player's
 * (src/ui/arrow.cpp), drawn the same way.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "lvgl.h"

namespace view::widgets {

enum class Arrow { Up, Down, Left, Right };
lv_obj_t* arrow(lv_obj_t* parent, Arrow which);
int32_t arrow_w(Arrow which);
int32_t arrow_h(Arrow which);

} // namespace view::widgets
