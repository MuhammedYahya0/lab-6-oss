#include "detector.h"
#include <math.h>
#include <math.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <errno.h>
#include <dirent.h>
#include <stdio.h>
#include <string.h>
/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */


double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++) {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    for (size_t i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;
            entropy -= p * (log(p) / log(2.0));
        }
    }

    return entropy;
}



int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    const size_t limit = 1024 * 1024;
    uint8_t *buf = malloc(limit);

    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < limit) {
        ssize_t n = read(fd, buf + total, limit - total);

        if (n < 0) {
            if (errno == EINTR)
                continue;

            free(buf);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buf);
        return 0;
    }

    double entropy = shannon_entropy(buf, total);

    free(buf);

    return entropy >= threshold ? 1 : 0;
}



size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    size_t dir_len = strlen(dir);
    int has_slash = (dir_len > 0 && dir[dir_len - 1] == '/');

    while (count < max && (entry = readdir(dp)) != NULL) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(entry->d_name);
        size_t path_len = dir_len + name_len + (has_slash ? 1 : 2);

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            break;

        snprintf(full_path, path_len, "%s%s%s",
                 dir, has_slash ? "" : "/",
                 entry->d_name);

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(dp);

    return count;
}
