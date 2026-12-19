#include <stddef.h>

void watch_free(const void *ptr, size_t size, const char *label);
void expect_wiped_free(void);
