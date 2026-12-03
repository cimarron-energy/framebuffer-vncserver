#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/input.h>
#include <linux/uinput.h>

#include "virtualmouse.h"
#include "logging.h"

#define VIRTUAL_MOUSE_MAX 32767

static int mousefd = -1;
static int rotation;
static int last_buttons;
static const int button_codes[] = { BTN_LEFT, BTN_MIDDLE, BTN_RIGHT };

static int send_events(struct input_event *events, size_t count)
{
    size_t bytes = count * sizeof(*events);
    ssize_t written;
    do {
        written = write(mousefd, events, bytes);
    } while (written < 0 && errno == EINTR);
    if (written != (ssize_t)bytes) {
        if (written < 0)
            error_print("Virtual mouse write failed: %s\n", strerror(errno));
        else
            error_print("Virtual mouse write incomplete: %ld of %lu bytes\n",
                        (long)written, (unsigned long)bytes);
        return 0;
    }
    return 1;
}

static void set_event(struct input_event *event, unsigned short type, unsigned short code, int value)
{
    memset(event, 0, sizeof(*event));
    event->type = type;
    event->code = code;
    event->value = value;
}

int init_virtual_mouse(int rotate)
{
    if (rotate != 0 && rotate != 90 && rotate != 180 && rotate != 270) {
        error_print("Invalid virtual mouse rotation: %d\n", rotate);
        return 0;
    }
    mousefd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (mousefd < 0) {
        error_print("Cannot open /dev/uinput: %s\n", strerror(errno));
        return 0;
    }

    if (ioctl(mousefd, UI_SET_EVBIT, EV_KEY) < 0 ||
        ioctl(mousefd, UI_SET_KEYBIT, BTN_LEFT) < 0 ||
        ioctl(mousefd, UI_SET_KEYBIT, BTN_MIDDLE) < 0 ||
        ioctl(mousefd, UI_SET_KEYBIT, BTN_RIGHT) < 0 ||
        ioctl(mousefd, UI_SET_EVBIT, EV_ABS) < 0 ||
        ioctl(mousefd, UI_SET_ABSBIT, ABS_X) < 0 ||
        ioctl(mousefd, UI_SET_ABSBIT, ABS_Y) < 0 ||
        ioctl(mousefd, UI_SET_EVBIT, EV_REL) < 0 ||
        ioctl(mousefd, UI_SET_RELBIT, REL_X) < 0 ||
        ioctl(mousefd, UI_SET_RELBIT, REL_Y) < 0 ||
        ioctl(mousefd, UI_SET_RELBIT, REL_WHEEL) < 0 ||
        ioctl(mousefd, UI_SET_RELBIT, REL_HWHEEL) < 0) {
        error_print("Cannot configure virtual mouse: %s\n", strerror(errno));
        close(mousefd);
        mousefd = -1;
        return 0;
    }

    struct uinput_user_dev device;
    memset(&device, 0, sizeof(device));
    snprintf(device.name, sizeof(device.name), "ArcFlex VNC Mouse");
    device.id.bustype = BUS_VIRTUAL;
    device.id.vendor = 1;
    device.id.product = 1;
    device.id.version = 1;
    device.absmax[ABS_X] = VIRTUAL_MOUSE_MAX;
    device.absmax[ABS_Y] = VIRTUAL_MOUSE_MAX;
    ssize_t written;
    do {
        written = write(mousefd, &device, sizeof(device));
    } while (written < 0 && errno == EINTR);
    if (written != (ssize_t)sizeof(device)) {
        if (written < 0)
            error_print("Cannot configure virtual mouse device: %s\n", strerror(errno));
        else
            error_print("Incomplete virtual mouse device configuration\n");
        close(mousefd);
        mousefd = -1;
        return 0;
    }
    if (ioctl(mousefd, UI_DEV_CREATE) < 0) {
        error_print("Cannot create virtual mouse: %s\n", strerror(errno));
        close(mousefd);
        mousefd = -1;
        return 0;
    }
    rotation = rotate;
    last_buttons = 0;
    info_print("Created virtual VNC mouse\n");
    return 1;
}

static int scale_position(int position, unsigned int size)
{
    if (size <= 1 || position <= 0)
        return 0;
    if ((unsigned int)position >= size - 1)
        return VIRTUAL_MOUSE_MAX;
    return (int)((int64_t)position * VIRTUAL_MOUSE_MAX / (size - 1));
}

void injectVirtualMouseEvent(const struct fb_var_screeninfo *scrinfo, int buttonMask, int x, int y)
{
    if (mousefd < 0)
        return;

    int xin = x;
    int yin = y;
    switch (rotation) {
    case 90:
        x = yin;
        y = (int)scrinfo->yres - 1 - xin;
        break;
    case 180:
        x = (int)scrinfo->xres - 1 - xin;
        y = (int)scrinfo->yres - 1 - yin;
        break;
    case 270:
        x = (int)scrinfo->xres - 1 - yin;
        y = xin;
        break;
    }

    struct input_event events[4];
    set_event(&events[0], EV_ABS, ABS_X, scale_position(x, scrinfo->xres));
    set_event(&events[1], EV_ABS, ABS_Y, scale_position(y, scrinfo->yres));
    set_event(&events[2], EV_SYN, SYN_REPORT, 0);
    if (!send_events(events, 3))
        return;

    for (int i = 0; i < 3; ++i) {
        int bit = 1 << i;
        if ((last_buttons ^ buttonMask) & bit) {
            set_event(&events[0], EV_KEY, button_codes[i], !!(buttonMask & bit));
            set_event(&events[1], EV_SYN, SYN_REPORT, 0);
            if (!send_events(events, 2))
                return;
            last_buttons = (last_buttons & ~bit) | (buttonMask & bit);
        }
    }

    int pressed = buttonMask & ~last_buttons;
    int vertical = !!(pressed & (1 << 3)) - !!(pressed & (1 << 4));
    int horizontal = !!(pressed & (1 << 6)) - !!(pressed & (1 << 5));
    int count = 0;
    if (vertical)
        set_event(&events[count++], EV_REL, REL_WHEEL, vertical);
    if (horizontal)
        set_event(&events[count++], EV_REL, REL_HWHEEL, horizontal);
    if (count) {
        set_event(&events[count++], EV_SYN, SYN_REPORT, 0);
        if (!send_events(events, count))
            return;
    }
    last_buttons = buttonMask;
}

void releaseVirtualMouseButtons(void)
{
    if (mousefd < 0)
        return;
    for (int i = 0; i < 3; ++i) {
        int bit = 1 << i;
        if (last_buttons & bit) {
            struct input_event events[2];
            set_event(&events[0], EV_KEY, button_codes[i], 0);
            set_event(&events[1], EV_SYN, SYN_REPORT, 0);
            if (send_events(events, 2))
                last_buttons &= ~bit;
        }
    }
    last_buttons &= 7;
}

void cleanup_virtual_mouse(void)
{
    if (mousefd >= 0) {
        if (ioctl(mousefd, UI_DEV_DESTROY) < 0)
            error_print("Cannot destroy virtual mouse: %s\n", strerror(errno));
        close(mousefd);
        mousefd = -1;
    }
}
