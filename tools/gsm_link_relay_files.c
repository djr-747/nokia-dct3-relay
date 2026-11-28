/* Owner-only relay management files; no firmware or emulator access. */
#include "gsm_link_relay_files.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>

static int hex_nibble(char c, unsigned *out)
{
    if (c >= '0' && c <= '9') {
        *out = (unsigned)(c - '0');
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (unsigned)(c - 'a') + 10u;
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *out = (unsigned)(c - 'A') + 10u;
        return 1;
    }
    return 0;
}

/* Parse one credentials line into slot creds[n].  Returns 1 on success,
 * 0 on blank/comment, -1 on malformed (caller reports the line). */
static int parse_cred_line(char *line, GsmLinkRelayCredential *cred)
{
    char *save = NULL;
    char *extension;
    char *credential_id;
    char *device_id;
    char *secret_hex;
    size_t i;

    while (*line == ' ' || *line == '\t')
        line++;
    if (*line == '\0' || *line == '\n' || *line == '#')
        return 0;
    extension = strtok_r(line, " \t\r\n", &save);
    credential_id = strtok_r(NULL, " \t\r\n", &save);
    device_id = strtok_r(NULL, " \t\r\n", &save);
    secret_hex = strtok_r(NULL, " \t\r\n", &save);
    if (!extension || !credential_id || !device_id || !secret_hex)
        return -1;
    if (strtok_r(NULL, " \t\r\n", &save) != NULL)
        return -1;
    memset(cred, 0, sizeof *cred);
    for (i = 0; extension[i] != '\0'; i++) {
        if (i >= 24u || extension[i] < '0' || extension[i] > '9')
            return -1;
        cred->extension[i] = extension[i];
    }
    if (i == 0u)
        return -1;
    if (strlen(credential_id) == 0u ||
        strlen(credential_id) > 128u ||
        strlen(device_id) == 0u || strlen(device_id) > 128u ||
        strlen(secret_hex) != 64u)
        return -1;
    memcpy(cred->credential_id, credential_id, strlen(credential_id) + 1u);
    memcpy(cred->device_id, device_id, strlen(device_id) + 1u);
    for (i = 0u; i < 32u; i++) {
        unsigned hi, lo;
        if (!hex_nibble(secret_hex[2u * i], &hi) ||
            !hex_nibble(secret_hex[2u * i + 1u], &lo))
            return -1;
        cred->device_secret[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

int gsm_link_relay_file_load(const char *path, GsmLinkRelayConfig *cfg, uint64_t *generation)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    FILE *f = NULL;
    struct stat st;
    char line[512];
    unsigned lineno = 0u;

    *generation = 0;
    if (fd >= 0) {
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 16384 ||
            st.st_uid != geteuid() || (st.st_mode & 0077)) { close(fd); return -1; }
        f = fdopen(fd, "r");
        if (!f) close(fd);
    }
    if (!f) {
        fprintf(stderr, "relayd: cannot open creds file '%s': %s\n", path,
                strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof line, f)) {
        int rc;
        lineno++;
        if (lineno == 1 && !strncmp(line, "# generation ", 13)) {
            char tail; unsigned long long value;
            if (sscanf(line, "# generation %llu %c", &value, &tail) != 1 || !value) { fclose(f); return -1; }
            *generation = (uint64_t)value;
        }
        if (cfg->cred_count >= GSM_LINK_RELAY_MAX_DEVICES && line[0] != '#') {
            fprintf(stderr, "relayd: creds file over capacity at line %u\n",
                    lineno);
            fclose(f);
            return -1;
        }
        if (strchr(line, '\n') == NULL && !feof(f)) {
            fprintf(stderr, "relayd: line %u too long\n", lineno);
            fclose(f);
            return -1;
        }
        if (cfg->cred_count >= GSM_LINK_RELAY_MAX_DEVICES) continue;
        rc = parse_cred_line(line,
                             &cfg->creds[cfg->cred_count]);
        if (rc < 0) {
            fprintf(stderr, "relayd: malformed creds at line %u\n",
                    lineno);
            fclose(f);
            return -1;
        }
        if (rc > 0)
            cfg->cred_count++;
    }
    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    if (cfg->cred_count == 0u && !*generation) {
        fprintf(stderr, "relayd: no credentials in '%s'\n", path);
        return -1;
    }
    return 0;
}

int gsm_link_relay_file_status(const char *path, const GsmLinkRelay *r, uint64_t generation)
{
    char temporary[1024]; unsigned i, j, emitted = 0; FILE *f; int fd;
    struct timespec wall;
    if (snprintf(temporary, sizeof temporary, "%s.new", path) >= (int)sizeof temporary) return -1;
    fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    f = fdopen(fd, "w"); if (!f) { close(fd); return -1; }
    clock_gettime(CLOCK_REALTIME, &wall);
    fprintf(f, "{\"generation\":%llu,\"updatedAt\":%llu,\"devices\":[",
        (unsigned long long)generation, (unsigned long long)wall.tv_sec * 1000 + wall.tv_nsec / 1000000);
    for (i = 0; i < r->config.cred_count; i++) {
        int online = 0, registered = 0;
        if (!(r->credential_active & (1u << i))) continue;
        for (j = 0; j < GSM_LINK_RELAY_MAX_CONNS; j++)
            if (r->conns[j].used && r->conns[j].device == (int)i) {
                online = 1; registered |= r->conns[j].registered;
            }
        fprintf(f, "%s{\"id\":\"%s\",\"online\":%s,\"registered\":%s}", emitted++ ? "," : "",
            r->config.creds[i].device_id, online ? "true" : "false", registered ? "true" : "false");
    }
    fprintf(f, "]}\n");
    if (fflush(f) || ferror(f)) { fclose(f); unlink(temporary); return -1; }
    if (fclose(f) || rename(temporary, path)) { unlink(temporary); return -1; }
    return 0;
}
