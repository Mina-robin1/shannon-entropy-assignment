#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024 * 1024)  

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (count[b] == 0)
            continue;              
        double p = (double)count[b] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t len = 0;
    while (len < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + len, SAMPLE_SIZE - len);
        if (n == 0)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        len += (size_t)n;
    }
    close(fd);

    int result = len > 0 && shannon_entropy(buf, len) >= threshold;
    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t found = 0;
    struct dirent *entry;
    while (found < max && (entry = readdir(d)) != NULL) {
        size_t size = strlen(dir) + strlen(entry->d_name) + 2; /* '/' and '\0' */
        char *path = malloc(size);
        if (path == NULL)
            break;
        snprintf(path, size, "%s/%s", dir, entry->d_name);

        if (looks_encrypted(path, threshold) == 1)
            flagged[found++] = path;
        else
            free(path);
    }

    closedir(d);
    return found;
}

#define LOW_ENTROPY   6.0
#define HIGH_ENTROPY  7.5
#define MAX_WATCHED   1024

int detect_burst(const char *dir, unsigned window_sec, size_t min_files)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    char *low[MAX_WATCHED];
    size_t n = 0;
    struct dirent *entry;
    while (n < MAX_WATCHED && (entry = readdir(d)) != NULL) {
        char path[4096];
        int len = snprintf(path, sizeof path, "%s/%s", dir, entry->d_name);
        if (len < 0 || (size_t)len >= sizeof path)
            continue;
        if (looks_encrypted(path, LOW_ENTROPY) == 0 &&
            (low[n] = strdup(path)) != NULL)
            n++;
    }
    closedir(d);

    sleep(window_sec);

    size_t jumped = 0;
    for (size_t i = 0; i < n; i++) {
        if (looks_encrypted(low[i], HIGH_ENTROPY) == 1)
            jumped++;
        free(low[i]);
    }

    int alert = min_files > 0 && jumped >= min_files;
    if (alert)
        printf("ALERT: %zu files in %s became high entropy within %u s\n",
               jumped, dir, window_sec);
    return alert;
}