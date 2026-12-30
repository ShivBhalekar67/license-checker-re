#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CONSTANT 53926u

enum license_type { FREE, PRO, ADMIN, LICENSE_COUNT };

struct user {
    char name[32];
    uint8_t type;
    uint16_t code;
};

static void free_mode(void)  { puts("FREE features unlocked"); }
static void pro_mode(void)   { puts("PRO features unlocked"); }
static void admin_mode(void) { puts("ADMIN features unlocked"); }

static void (*const handlers[LICENSE_COUNT])(void) = {
    free_mode, pro_mode, admin_mode
};

static uint16_t derive_code(const char *name, uint8_t type) {
    uint32_t v = 0;
    for (size_t i = 0; name[i] != '\0'; i++) {
        v ^= (uint8_t)name[i];
        v ^= CONSTANT;
        v *= 597;
        v >>= 5;
        v &= 0xFFFF;
    }
    switch (type) {
        case FREE:  v ^= 0x1111; break;
        case PRO:   v ^= 0x2222; break;
        case ADMIN: v += 0x3333; break;
    }
    return (uint16_t)v;
}

static int parse_type(const char *s, size_t len) {
    if (len == 4 && strncmp(s, "FREE", 4) == 0)  return FREE;
    if (len == 3 && strncmp(s, "PRO", 3) == 0)   return PRO;
    if (len == 5 && strncmp(s, "ADMIN", 5) == 0) return ADMIN;
    return -1;
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <username> <TYPE-HEXCODE>\n", argv[0]);
        return 1;
    }

    struct user u = {0};
    if (strlen(argv[1]) >= sizeof u.name) {
        fputs("username too long\n", stderr);
        return 1;
    }
    snprintf(u.name, sizeof u.name, "%s", argv[1]);

    const char *dash = strchr(argv[2], '-');
    if (!dash) {
        fputs("invalid key format\n", stderr);
        return 1;
    }

    int t = parse_type(argv[2], (size_t)(dash - argv[2]));
    if (t < 0) {
        fputs("unknown license type\n", stderr);
        return 1;
    }

    char *end;
    unsigned long code = strtoul(dash + 1, &end, 16);
    if (end == dash + 1 || *end != '\0' || code > 0xFFFF) {
        fputs("invalid code\n", stderr);
        return 1;
    }

    u.type = (uint8_t) t;
    u.code = (uint16_t) code;

    if (derive_code(u.name, u.type) != u.code) {
        puts("invalid license");
        return 1;
    }

    handlers[u.type]();
    return 0;
}