/*
 * ota_daemon.c - Minimal TCP framing receiver for signed .ota packages.
 *
 * Wire protocol (big-endian fixed header + payload + CRC32):
 *   Bytes 0..3   : Magic "OTA1" (0x4F 0x54 0x41 0x31)
 *   Bytes 4..7   : uint32_t payload_size (1 .. MAX_PKG_BYTES)
 *   Bytes 8..11  : uint32_t crc32 (IEEE 802.3 over payload)
 *   Bytes 12..N  : payload bytes
 *
 * Reply byte: 0x06 (ACK after atomic rename & installer spawn) or 0x15 (NAK).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#define OTA_MAGIC 0x4F544131u
#define MAX_PKG_BYTES (128u * 1024u * 1024u)

static volatile sig_atomic_t stop_flag;
static void on_sig(int s) { (void)s; stop_flag = 1; }

static uint32_t crc32_update(uint32_t crc, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc;
}

static int read_exact(int fd, uint8_t *dst, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, dst + off, n - off);
        if (r == 0) return -1;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

static int write_byte(int fd, uint8_t b)
{
    ssize_t w;
    do { w = write(fd, &b, 1); } while (w < 0 && errno == EINTR);
    return w == 1 ? 0 : -1;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static int handle_client(int cfd, const char *dir, const char *installer)
{
    uint8_t hdr[12];
    if (read_exact(cfd, hdr, sizeof hdr) != 0) return -1;
    if (be32(hdr) != OTA_MAGIC) { write_byte(cfd, 0x15); return -1; }

    uint32_t want = be32(hdr + 4);
    uint32_t want_crc = be32(hdr + 8);
    if (want == 0 || want > MAX_PKG_BYTES) { write_byte(cfd, 0x15); return -1; }

    mkdir(dir, 0755);
    char part[512], fin[512], aborted[512];
    snprintf(part, sizeof part, "%s/incoming.ota.part", dir);
    snprintf(fin, sizeof fin, "%s/incoming.ota", dir);
    snprintf(aborted, sizeof aborted, "%s/incoming.ota.part.aborted", dir);
    unlink(aborted);

    struct statvfs sv;
    if (statvfs(dir, &sv) == 0 &&
        (unsigned long long)sv.f_bavail * sv.f_frsize < 3ull * want + 16ull * 1024u * 1024u) {
        write_byte(cfd, 0x15);
        return -1;
    }

    FILE *fp = fopen(part, "wb");
    if (!fp) { write_byte(cfd, 0x15); return -1; }

    uint8_t buf[4096];
    uint32_t got = 0, crc = 0xFFFFFFFFu;
    int fail = 0;
    while (got < want) {
        size_t chunk = want - got > sizeof buf ? sizeof buf : (size_t)(want - got);
        if (read_exact(cfd, buf, chunk) != 0) { fail = 1; break; }
        if (fwrite(buf, 1, chunk, fp) != chunk) { fail = 1; break; }
        crc = crc32_update(crc, buf, chunk);
        got += (uint32_t)chunk;
    }
    if (fflush(fp) != 0 || fsync(fileno(fp)) != 0) fail = 1;
    fclose(fp);

    if (fail || (~crc) != want_crc) {
        rename(part, aborted);
        write_byte(cfd, 0x15);
        return -1;
    }
    if (rename(part, fin) != 0) {
        rename(part, aborted);
        write_byte(cfd, 0x15);
        return -1;
    }

    write_byte(cfd, 0x06);
    if (installer) {
        pid_t pid = fork();
        if (pid == 0) {
            setsid();
            char *av[] = { (char *)installer, fin, NULL };
            execv(installer, av);
            _exit(127);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    int port = 5050;
    const char *dir = "/var/lib/tiny-ota/incoming";
    const char *installer = NULL;
    int once = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
        else if (!strcmp(argv[i], "--installer") && i + 1 < argc) installer = argv[++i];
        else if (!strcmp(argv[i], "--once")) once = 1;
        else {
            fprintf(stderr, "usage: %s [--port N] [--dir DIR] [--installer PATH] [--once]\n", argv[0]);
            return 2;
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(lfd, 4) != 0) {
        perror("bind/listen");
        close(lfd);
        return 1;
    }

    while (!stop_flag) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_client(cfd, dir, installer);
        close(cfd);
        if (once) break;
    }
    close(lfd);
    return 0;
}
