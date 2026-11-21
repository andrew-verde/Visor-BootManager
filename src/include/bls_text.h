/* bls_text.h - pure text helpers for BLS entries: GRUB variable expansion,
 * initrd path lists, version compare. No EFI calls, so tools/test_bls.c can
 * build them on the host (make test-bls). */
#ifndef BLS_TEXT_H
#define BLS_TEXT_H

#ifdef BLS_TEXT_HOST
#include <stddef.h>
#include <stdint.h>
typedef uint16_t CHAR16;
typedef size_t   UINTN;
#else
#include <efi.h>
#endif

/* boot_entry_t.initrd_path and deployment_t.initrd may hold several paths
 * joined by this character (BLS entries with more than one initrd). FAT
 * cannot hold '|' in a filename and no distro puts one in /boot, so a single
 * path from boot.conf, the file browser or a snapshot never contains it.
 * Paths can contain spaces, so a space would not be safe. */
#define VISOR_INITRD_SEP ((CHAR16)'|')

void* efi_allocate_pool(UINTN size);
void  efi_free_pool(void *ptr);

/* Variables from a grubenv block. Keys and values point into the buffer
 * given to bls_env_parse(), which must outlive the table. */
#define BLS_ENV_MAX 32
typedef struct {
    int     n;
    CHAR16 *key[BLS_ENV_MAX];
    CHAR16 *val[BLS_ENV_MAX];
} bls_env_t;

void    bls_env_parse(bls_env_t *env, CHAR16 *buf);
CHAR16* bls_expand(const CHAR16 *s, const bls_env_t *env);
CHAR16* bls_initrd_list(const CHAR16 *s);
int     bls_vercmp(const CHAR16 *a, const CHAR16 *b);

#endif
