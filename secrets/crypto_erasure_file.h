#ifndef RADOXV_SECURITY_CRYPTO_ERASURE_FILE_H
#define RADOXV_SECURITY_CRYPTO_ERASURE_FILE_H

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <wchar.h>
#include <windows.h>
#include <bcrypt.h>

static int security_write_sealed_file(const unsigned char *path, size_t path_len,
                                     const unsigned char *wire, size_t wire_len) {
    /* Use full paths to keep staging and replacement independent of cwd changes. */
    wchar_t input[MAX_PATH], target[MAX_PATH], tmp[MAX_PATH], *leaf;
    if (path_len == 0 || path_len >= INT_MAX || memchr(path, 0, path_len))
        return 1;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path,
                                (int)path_len, input, MAX_PATH - 1);
    if (!n)
        return 1;
    input[n] = 0;
    DWORD len = GetFullPathNameW(input, MAX_PATH, target, &leaf);
    if (!len || len >= MAX_PATH || !leaf || !*leaf || wcschr(leaf, L':') ||
        target[0] == L'\\' || target[len - 1] == L'.' || target[len - 1] == L' ')
        return 1;

    size_t dir_len = (size_t)(leaf - target);
    if (dir_len + 48 >= MAX_PATH)
        return 1;
    uint64_t suffix;
    if (BCryptGenRandom(NULL, (PUCHAR)&suffix, sizeof suffix,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return 1;
    memcpy(tmp, target, dir_len * sizeof(wchar_t));
    HANDLE fd = INVALID_HANDLE_VALUE;
    for (unsigned i = 0; i < 128; i++) {
        int name_len = _snwprintf(tmp + dir_len, MAX_PATH - dir_len,
                                  L".security-sealed.%lu.%08lx%08lx.%u",
                                  (unsigned long)GetCurrentProcessId(),
                                  (unsigned long)(suffix >> 32),
                                  (unsigned long)(uint32_t)suffix, i);
        if (name_len < 0 || (size_t)name_len >= MAX_PATH - dir_len)
            return 1;
        if (_wcsicmp(tmp, target) == 0)
            continue;
        fd = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (fd != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_FILE_EXISTS)
            return 1;
    }
    if (fd == INVALID_HANDLE_VALUE)
        return 1;

    DWORD written = 0;
    int ok = wire_len <= MAXDWORD && WriteFile(fd, wire, (DWORD)wire_len, &written, NULL)
        && written == wire_len && FlushFileBuffers(fd);
    if (!CloseHandle(fd))
        ok = 0;
    if (ok && MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return 0;
    DeleteFileW(tmp);
    return 1;
}

#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif

static int security_sealed_suffix(uint64_t *suffix) {
#ifdef __linux__
    ssize_t n;
    do { n = getrandom(suffix, sizeof *suffix, 0); } while (n < 0 && errno == EINTR);
    if (n == (ssize_t)sizeof *suffix)
        return 1;
#endif
    int fd;
    do { fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return 0;
    unsigned char *out = (unsigned char *)suffix;
    size_t off = 0;
    while (off < sizeof *suffix) {
        ssize_t got = read(fd, out + off, sizeof *suffix - off);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            break;
        off += (size_t)got;
    }
    close(fd);
    return off == sizeof *suffix;
}

static int security_sync_sealed_fd(int fd) {
    int rc;
    do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
    return rc;
}

static int security_write_sealed_file(const unsigned char *path, size_t path_len,
                                     const unsigned char *wire, size_t wire_len) {
    if (path_len == 0 || path_len == SIZE_MAX || memchr(path, 0, path_len))
        return 1;
    char *full = malloc(path_len + 1);
    if (!full)
        return 1;
    memcpy(full, path, path_len);
    full[path_len] = 0;
    char *slash = strrchr(full, '/');
    const char *leaf = slash ? slash + 1 : full;
    if (!*leaf || !strcmp(leaf, ".") || !strcmp(leaf, "..")) {
        free(full);
        return 1;
    }
    uint64_t suffix;
    if (!security_sealed_suffix(&suffix)) {
        free(full);
        return 1;
    }
    const char *parent = ".";
    if (slash) {
        *slash = 0;
        parent = slash == full ? "/" : full;
    }
    /* Follow the caller's parent path once, then pin all file operations to it. */
    int dir = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) {
        free(full);
        return 1;
    }

    int result = 1, fd = -1;
    char tmp[64];
    for (unsigned i = 0; i < 128; i++) {
        snprintf(tmp, sizeof tmp, ".security-sealed.%ld.%016" PRIx64 ".%u",
                 (long)getpid(), suffix, i);
        if (!strcmp(tmp, leaf))
            continue;
        fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0 || errno != EEXIST)
            break;
    }
    if (fd >= 0) {
        size_t off = 0;
        while (off < wire_len) {
            size_t remaining = wire_len - off;
            size_t chunk = remaining > INT_MAX ? INT_MAX : remaining;
            ssize_t n = write(fd, wire + off, chunk);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            off += (size_t)n;
        }
        int ready = off == wire_len && security_sync_sealed_fd(fd) == 0;
        if (close(fd) != 0)
            ready = 0;
        if (ready && renameat(dir, tmp, dir, leaf) == 0)
            result = security_sync_sealed_fd(dir) == 0 ? 0 : 2;
        else
            unlinkat(dir, tmp, 0);
    }
    close(dir);
    free(full);
    return result;
}
#endif

#endif
