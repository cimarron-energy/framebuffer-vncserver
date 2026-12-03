#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <linux/input.h>
#include <linux/uinput.h>

int verbose;
static struct input_event recorded[128];
static size_t recorded_count;
static int fail_create;

int test_ioctl(int fd, unsigned long request, ...);

#define open test_open
#define ioctl test_ioctl
#define write test_write
#define close test_close
#include "../src/virtualmouse.c"
#undef open
#undef ioctl
#undef write
#undef close

int test_open(const char *path, int flags, ...)
{
    (void)flags;
    assert(strcmp(path, "/dev/uinput") == 0);
    return 42;
}

int test_ioctl(int fd, unsigned long request, ...)
{
    assert(fd == 42);
    if (request == UI_DEV_CREATE && fail_create) {
        errno = EIO;
        return -1;
    }
    return 0;
}

ssize_t test_write(int fd, const void *buf, size_t count)
{
    assert(fd == 42);
    if (count == sizeof(struct uinput_user_dev)) {
        const struct uinput_user_dev *device = buf;
        assert(strcmp(device->name, "ArcFlex VNC Mouse") == 0);
        assert(device->absmax[ABS_X] == VIRTUAL_MOUSE_MAX);
        assert(device->absmax[ABS_Y] == VIRTUAL_MOUSE_MAX);
    } else {
        assert(count % sizeof(struct input_event) == 0);
        size_t events = count / sizeof(struct input_event);
        assert(recorded_count + events <= sizeof(recorded) / sizeof(recorded[0]));
        memcpy(&recorded[recorded_count], buf, count);
        recorded_count += events;
    }
    return (ssize_t)count;
}

int test_close(int fd)
{
    assert(fd == 42);
    return 0;
}

static int count_event(unsigned short type, unsigned short code, int value)
{
    int count = 0;
    for (size_t i = 0; i < recorded_count; ++i)
        if (recorded[i].type == type && recorded[i].code == code && recorded[i].value == value)
            ++count;
    return count;
}

int main(void)
{
    struct fb_var_screeninfo screen;
    memset(&screen, 0, sizeof(screen));
    screen.xres = 800;
    screen.yres = 480;

    fail_create = 1;
    assert(!init_virtual_mouse(0));
    assert(mousefd == -1);
    fail_create = 0;
    assert(init_virtual_mouse(0));

    injectVirtualMouseEvent(&screen, 1, 799, 479);
    assert(count_event(EV_ABS, ABS_X, VIRTUAL_MOUSE_MAX) == 1);
    assert(count_event(EV_ABS, ABS_Y, VIRTUAL_MOUSE_MAX) == 1);
    assert(count_event(EV_KEY, BTN_LEFT, 1) == 1);

    injectVirtualMouseEvent(&screen, 1 | (1 << 3), 799, 479);
    injectVirtualMouseEvent(&screen, 1 | (1 << 3), 799, 479);
    assert(count_event(EV_REL, REL_WHEEL, 1) == 1);
    injectVirtualMouseEvent(&screen, 1, 799, 479);
    injectVirtualMouseEvent(&screen, 1 | (1 << 4), 799, 479);
    assert(count_event(EV_REL, REL_WHEEL, -1) == 1);
    injectVirtualMouseEvent(&screen, 1, 799, 479);
    injectVirtualMouseEvent(&screen, 1 | (1 << 5), -1, 600);
    assert(count_event(EV_REL, REL_HWHEEL, -1) == 1);
    assert(count_event(EV_ABS, ABS_X, 0) == 1);
    releaseVirtualMouseButtons();
    assert(count_event(EV_KEY, BTN_LEFT, 0) == 1);
    cleanup_virtual_mouse();

    recorded_count = 0;
    assert(init_virtual_mouse(180));
    injectVirtualMouseEvent(&screen, 0, 0, 0);
    assert(count_event(EV_ABS, ABS_X, VIRTUAL_MOUSE_MAX) == 1);
    assert(count_event(EV_ABS, ABS_Y, VIRTUAL_MOUSE_MAX) == 1);
    cleanup_virtual_mouse();

    recorded_count = 0;
    assert(init_virtual_mouse(90));
    injectVirtualMouseEvent(&screen, 0, 0, 799);
    assert(count_event(EV_ABS, ABS_X, VIRTUAL_MOUSE_MAX) == 1);
    assert(count_event(EV_ABS, ABS_Y, VIRTUAL_MOUSE_MAX) == 1);
    cleanup_virtual_mouse();
    assert(!init_virtual_mouse(45));
    puts("Virtual mouse tests passed");
    return 0;
}
