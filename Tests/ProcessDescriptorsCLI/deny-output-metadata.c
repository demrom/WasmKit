#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>

// Deny only metadata for the selected fixture file, including its duplicates.
static int deny_output_fstat(int fd, struct stat *result) {
    int status = fstat(fd, result);
    const char *path = getenv("PROBE_DENY_METADATA");
    const char *socket_fd = getenv("PROBE_DENY_SOCKET_FD");
    struct stat target;
    if ((socket_fd && fd == atoi(socket_fd)) ||
        (status == 0 && path && stat(path, &target) == 0 &&
         result->st_dev == target.st_dev && result->st_ino == target.st_ino)) {
        errno = EPERM;
        return -1;
    }
    return status;
}

__attribute__((used, section("__DATA,__interpose")))
static const struct { int (*replacement)(int, struct stat *); int (*original)(int, struct stat *); }
    interposer = {deny_output_fstat, fstat};
