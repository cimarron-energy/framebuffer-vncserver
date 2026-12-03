#pragma once

#include <linux/fb.h>

int init_virtual_mouse(int rotate);
void injectVirtualMouseEvent(const struct fb_var_screeninfo *scrinfo, int buttonMask, int x, int y);
void releaseVirtualMouseButtons(void);
void cleanup_virtual_mouse(void);
