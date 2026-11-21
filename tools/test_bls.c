/* test_bls.c - host tests for src/config/bls_text.c (BLS GRUB variable
 * expansion, initrd lists, version compare). Run with: make test-bls */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bls_text.h"

void* efi_allocate_pool(UINTN size) { return malloc(size); }
void  efi_free_pool(void *ptr) { free(ptr); }

static int fails, total;

/* -fshort-wchar makes L"..." 16-bit, matching CHAR16. */
static int eq16(const CHAR16 *a, const CHAR16 *b) {
    if (!a || !b) return a == b;
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void show(const CHAR16 *s) {
    if (!s) { printf("(null)"); return; }
    putchar('"');
    while (*s) putchar((char)*s++);
    putchar('"');
}

static void check_str(const char *what, CHAR16 *got, const CHAR16 *want) {
    total++;
    if (!eq16(got, want)) {
        fails++;
        printf("FAIL %s: got ", what); show(got);
        printf(", want "); show(want); printf("\n");
    }
    free(got);
}

static void check_int(const char *what, int got, int want) {
    total++;
    if (got != want) { fails++; printf("FAIL %s: got %d, want %d\n", what, got, want); }
}

/* grubenv text as GRUB writes it: header, key=value lines, '#' padding. */
static CHAR16* env_buf(const char *body) {
    char raw[1025];
    snprintf(raw, sizeof(raw), "# GRUB Environment Block\n%s", body);
    size_t n = strlen(raw);
    memset(raw + n, '#', 1024 - n);
    raw[1024] = 0;
    CHAR16 *w = malloc(1025 * sizeof(CHAR16));
    for (size_t i = 0; i <= 1024; i++) w[i] = (CHAR16)(unsigned char)raw[i];
    return w;
}

static int sign(int v) { return (v > 0) - (v < 0); }

int main(void) {
    bls_env_t empty = { 0 };

    /* Fedora with tuned unset: the placeholders drop out. */
    check_str("fedora options",
              bls_expand(L"root=UUID=x ro rhgb quiet $tuned_params", &empty),
              L"root=UUID=x ro rhgb quiet");
    check_str("fedora initrd",
              bls_initrd_list(L"/initramfs-1.img"),
              L"\\initramfs-1.img");

    /* RHEL 8 / upgraded Fedora: root= lives in grubenv's kernelopts. */
    CHAR16 *b = env_buf("saved_entry=abc\nkernelopts=root=/dev/sda2 ro \n"
                        "tuned_initrd=/early.img\n");
    bls_env_t env;
    bls_env_parse(&env, b);
    check_int("grubenv count", env.n, 3);
    check_str("$kernelopts expanded",
              bls_expand(L"$kernelopts $tuned_params", &env),
              L"root=/dev/sda2 ro");
    check_str("${kernelopts} expanded",
              bls_expand(L"${kernelopts} quiet", &env),
              L"root=/dev/sda2 ro quiet");
    check_str("$kernelopts unset dropped",
              bls_expand(L"$kernelopts quiet", &empty), L"quiet");
    CHAR16 *ix = bls_expand(L"/initramfs-1.img $tuned_initrd", &env);
    check_str("tuned_initrd list", bls_initrd_list(ix),
              L"\\initramfs-1.img|\\early.img");
    free(ix);
    free(b);

    /* Quoting: only standalone tokens outside quotes are variables. */
    check_str("quoted $ kept",
              bls_expand(L"note=\"hello $USER\" quiet $tuned_params", &empty),
              L"note=\"hello $USER\" quiet");
    check_str("unknown $foo kept",
              bls_expand(L"a $foo ${bar} root=$x", &empty),
              L"a $foo ${bar} root=$x");
    check_str("escaped quote does not open a quote",
              bls_expand(L"a=\\\"b   $tuned_params  c", &empty),
              L"a=\\\"b c");
    check_str("initrd quoting removed",
              bls_initrd_list(L"\"/my dir/a.img\" /b.img"),
              L"\\my dir\\a.img|\\b.img");
    check_str("empty initrd", bls_initrd_list(L"  "), NULL);

    /* grubenv: missing header, escapes, last value wins. */
    CHAR16 bad[] = L"kernelopts=root=/dev/sda2\n";
    bls_env_parse(&env, bad);
    check_int("no header -> no vars", env.n, 0);
    b = env_buf("kernelopts=a\\\\b\nkernelopts=second\n");
    bls_env_parse(&env, b);
    check_int("two entries", env.n, 2);
    check_int("escaped backslash", eq16(env.val[0], L"a\\b"), 1);
    check_str("last value wins", bls_expand(L"$kernelopts", &env), L"second");
    free(b);

    /* Versions. */
    check_int("~rc before final", sign(bls_vercmp(L"6.12~rc1", L"6.12")), -1);
    check_int("~~ before ~", sign(bls_vercmp(L"1~~", L"1~")), -1);
    check_int("numeric runs", sign(bls_vercmp(L"7.3.10", L"7.3.4")), 1);
    check_int("equal", bls_vercmp(L"7.3.4-300.fc45", L"7.3.4-300.fc45"), 0);

    printf("%d/%d passed\n", total - fails, total);
    return fails ? 1 : 0;
}
