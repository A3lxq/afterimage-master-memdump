/*
 * memholder.c -- a tiny, deliberately simple process whose only job is
 * to genuinely hold this deployment's secrets in different parts of
 * its own memory image (global/static data, heap allocations, and two
 * different stack frames), plus process environment, long enough for
 * the parent (generate_artifacts.py / core_writer.py) to acquire a
 * real snapshot of its memory via /proc/<pid>/maps + /proc/<pid>/mem
 * -- the same mechanism real memory-acquisition tools (gcore, LiME,
 * procdump, etc.) ultimately rely on. No flag value is compiled into
 * this binary; it is built once at Docker-image-build time and
 * receives every secret at runtime, fresh per deployment, via argv,
 * envp and stdin.
 *
 * Flags 9 and 10 (plus one decoy) are deliberately NOT passed via
 * argv/envp -- those land in the stack's argv/envp area for the
 * lifetime of the process regardless of what the program does with
 * them, which would make them trivially "plain-text" findable. They
 * come in over a plain pipe (stdin) instead, are copied into heap
 * buffers, and are XOR-obfuscated with a single-byte key IN PLACE
 * before the plaintext stack copies are scrubbed -- so the only trace
 * of flags 9/10 anywhere in the final memory image is the obfuscated
 * heap bytes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FLAGLEN 15 /* strlen("HLC{xxxxxxxxxx}") */
#define KEY9 0x5A
#define KEY10 0xA3
#define KEYDECOY 0x17

static char global_cfg_a[64];
static char global_cfg_b[64];
static volatile char sink;

static void read_exact(int fd, char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) _exit(1);
        got += (size_t)r;
    }
}

static void level_c(const char *flag6, int ready_fd, int sync_fd) {
    char stack_deepest_buf[64];
    memset(stack_deepest_buf, 0, sizeof(stack_deepest_buf));
    strncpy(stack_deepest_buf, flag6, sizeof(stack_deepest_buf) - 1);
    sink = stack_deepest_buf[0];

    /* Signal readiness, then block until the parent has finished
     * acquiring our memory. Every local variable in this frame and
     * every frame above us is still live on the stack while we wait
     * here. */
    char ready_byte = 1;
    if (write(ready_fd, &ready_byte, 1) != 1) _exit(2);
    char ack;
    read_exact(sync_fd, &ack, 1);
    sink = stack_deepest_buf[0]; /* touch again after waking */
}

static void level_b(const char *flag6, int ready_fd, int sync_fd) {
    char filler[32];
    memset(filler, 0x5c, sizeof(filler));
    level_c(flag6, ready_fd, sync_fd);
    sink = filler[0];
}

static void level_a(const char *flag6, const char *flag8, int ready_fd, int sync_fd) {
    char stack_shallow_buf[64];
    memset(stack_shallow_buf, 0, sizeof(stack_shallow_buf));
    strncpy(stack_shallow_buf, flag8, sizeof(stack_shallow_buf) - 1);
    level_b(flag6, ready_fd, sync_fd);
    sink = stack_shallow_buf[0];
}

int main(int argc, char **argv) {
    if (argc != 10) {
        fprintf(stderr,
                "usage: %s flag1 flag2 flag3 flag4 flag5 flag6 flag8 ready_fd sync_fd\n",
                argv[0]);
        return 2;
    }
    memset(global_cfg_a, 0, sizeof(global_cfg_a));
    memset(global_cfg_b, 0, sizeof(global_cfg_b));
    strncpy(global_cfg_a, argv[1], sizeof(global_cfg_a) - 1);
    strncpy(global_cfg_b, argv[2], sizeof(global_cfg_b) - 1);

    char *heap1 = strdup(argv[3]);
    char *heap2 = strdup(argv[4]);
    char *heap3 = strdup(argv[5]);
    if (!heap1 || !heap2 || !heap3) return 3;

    /* flag9 / flag10 / one decoy arrive raw over stdin -- see the
     * file header comment for why. */
    char plain9[FLAGLEN + 1] = {0};
    char plain10[FLAGLEN + 1] = {0};
    char plaindecoy[FLAGLEN + 1] = {0};
    char nl;
    read_exact(0, plain9, FLAGLEN);
    read_exact(0, &nl, 1);
    read_exact(0, plain10, FLAGLEN);
    read_exact(0, &nl, 1);
    read_exact(0, plaindecoy, FLAGLEN);
    read_exact(0, &nl, 1);

    char *xorblob9 = malloc(FLAGLEN);
    char *xorblob10 = malloc(FLAGLEN);
    char *xorblobdecoy = malloc(FLAGLEN);
    if (!xorblob9 || !xorblob10 || !xorblobdecoy) return 4;
    for (int i = 0; i < FLAGLEN; i++) {
        xorblob9[i] = plain9[i] ^ KEY9;
        xorblob10[i] = plain10[i] ^ KEY10;
        xorblobdecoy[i] = plaindecoy[i] ^ KEYDECOY;
    }
    /* Scrub the transient plaintext copies now that they're encoded. */
    memset(plain9, 0, sizeof(plain9));
    memset(plain10, 0, sizeof(plain10));
    memset(plaindecoy, 0, sizeof(plaindecoy));

    /* heap1..3 and the xor blobs are intentionally never freed --
     * they need to stay resident for the process's whole lifetime.
     * This reference keeps the optimizer from ever being tempted to
     * discard them (condition is always false in practice). */
    if (heap1[0] == 0 && heap2[0] == 0 && xorblob9[0] == 0 && xorblob10[0] == 0 &&
        xorblobdecoy[0] == 0 && heap3[0] == 0)
        return 5;

    int ready_fd = atoi(argv[8]);
    int sync_fd = atoi(argv[9]);
    level_a(argv[6], argv[7], ready_fd, sync_fd);
    return 0;
}
