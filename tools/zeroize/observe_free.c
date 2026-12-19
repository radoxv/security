#include "observe_free.h"

#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const unsigned char *watched;
static size_t watched_size;
static const char *path;

static void fail(const char *reason)
{
    fprintf(stderr, "%s: %s\n", path, reason);
    exit(EXIT_FAILURE);
}

void watch_free(const void *ptr, size_t size, const char *label)
{
    path = label;
    if (watched || !ptr || size == 0)
        fail("invalid wipe probe");
    watched = ptr;
    watched_size = size;
    for (size_t i = 0; i < watched_size; ++i)
        if (watched[i] != 0xa5)
            fail("fixture did not seed the entire allocation");
}

void expect_wiped_free(void)
{
    if (watched)
        fail("expected release did not reach free");
    puts(path);
}

void __real_free(void *ptr);

// Link-time interposition observes live storage without adding a read to V's
// optimized code or touching storage after the allocator has reclaimed it.
void __wrap_free(void *ptr)
{
    if (watched && ptr && (uintptr_t)watched >= (uintptr_t)ptr) {
        // V's managed arrays may place their data after an allocator header.
        size_t offset = (uintptr_t)watched - (uintptr_t)ptr;
        size_t usable = malloc_usable_size(ptr);
        if (offset < usable) {
            if (watched_size > usable - offset)
                fail("watched bytes exceed the released allocation");
            for (size_t i = 0; i < watched_size; ++i)
                if (watched[i] != 0)
                    fail("released byte was not wiped");
            watched = NULL;
        }
    }
    __real_free(ptr);
}
