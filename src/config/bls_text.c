/* bls_text.c - pure text helpers for BLS entries (feature: bls).
 * See bls_text.h; tested on the host by tools/test_bls.c. */
#include "bls_text.h"

static int is_ws(CHAR16 c) { return c == ' ' || c == '\t'; }

static int is_name_char(CHAR16 c, int first) {
    if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return 1;
    return !first && c >= '0' && c <= '9';
}

/* Fills env from a grubenv block: a "# GRUB Environment Block" header, then
 * key=value lines, padded with '#'. GRUB escapes '\' and newline in values
 * with a backslash. Parses buf in place; without the header env stays empty. */
void bls_env_parse(bls_env_t *env, CHAR16 *buf) {
    static const char hdr[] = "# GRUB Environment Block";
    env->n = 0;
    if (!buf) return;
    for (UINTN i = 0; hdr[i]; i++)
        if (buf[i] != (CHAR16)hdr[i]) return;

    UINTN r = 0;
    while (buf[r] && buf[r] != '\n') r++;
    int more = buf[r] == '\n';
    while (more) {
        UINTN start = r + 1, eol = start;
        while (buf[eol] && buf[eol] != '\n')
            eol += (buf[eol] == '\\' && buf[eol + 1]) ? 2 : 1;
        more = buf[eol] == '\n';
        UINTN eq = start;
        while (eq < eol && buf[eq] != '=') eq++;
        if (buf[start] != '#' && eq > start && eq < eol && env->n < BLS_ENV_MAX) {
            UINTN w = eq + 1;
            for (UINTN i = eq + 1; i < eol; i++) {
                if (buf[i] == '\\' && i + 1 < eol) i++;
                buf[w++] = buf[i];
            }
            buf[eq] = 0;
            buf[w] = 0;                        /* may overwrite the '\n' at eol */
            env->key[env->n] = &buf[start];
            env->val[env->n] = &buf[eq + 1];
            env->n++;
        }
        r = eol;
    }
}

/* One token: runs to the next space/tab outside double quotes; a backslash
 * escapes the next character. Returns the index just past the token. */
static UINTN token_end(const CHAR16 *s, UINTN r) {
    int in_q = 0;
    while (s[r] && (in_q || !is_ws(s[r]))) {
        if (s[r] == '\\' && s[r + 1]) r += 2;
        else { if (s[r] == '"') in_q = !in_q; r++; }
    }
    return r;
}

/* If s[start..end) is exactly "$name" or "${name}", sets the name span. */
static int var_name(const CHAR16 *s, UINTN start, UINTN end,
                    UINTN *ns, UINTN *nl) {
    if (end - start < 2 || s[start] != '$') return 0;
    UINTN a = start + 1, b = end;
    if (s[a] == '{') {
        if (s[end - 1] != '}') return 0;
        a++; b--;
    }
    if (a >= b) return 0;
    for (UINTN i = a; i < b; i++)
        if (!is_name_char(s[i], i == a)) return 0;
    *ns = a; *nl = b - a;
    return 1;
}

static int name_is(const CHAR16 *s, UINTN n, const char *lit) {
    UINTN i = 0;
    for (; i < n; i++) if (!lit[i] || s[i] != (CHAR16)lit[i]) return 0;
    return lit[i] == 0;
}

static const CHAR16* env_get(const bls_env_t *env, const CHAR16 *s, UINTN n) {
    if (!env) return NULL;
    for (int i = env->n - 1; i >= 0; i--) {         /* last one wins, as in GRUB */
        const CHAR16 *k = env->key[i];
        UINTN j = 0;
        while (j < n && k[j] == s[j]) j++;
        if (j == n && k[n] == 0) return env->val[i];
    }
    return NULL;
}

/* Copies s[a..b) to out (if non-NULL) after a space when *w > 0. */
static void emit(CHAR16 *out, UINTN *w, const CHAR16 *s, UINTN a, UINTN b) {
    while (a < b && is_ws(s[a])) a++;
    while (b > a && is_ws(s[b - 1])) b--;
    if (a == b) return;
    if (*w) { if (out) out[*w] = ' '; (*w)++; }
    for (UINTN i = a; i < b; i++) { if (out) out[*w] = s[i]; (*w)++; }
}

static UINTN expand_into(const CHAR16 *s, const bls_env_t *env, CHAR16 *out) {
    UINTN r = 0, w = 0;
    while (s[r]) {
        while (is_ws(s[r])) r++;
        if (!s[r]) break;
        UINTN start = r, ns, nl;
        r = token_end(s, r);
        if (var_name(s, start, r, &ns, &nl)) {
            const CHAR16 *v = env_get(env, &s[ns], nl);
            if (v) {
                UINTN vl = 0; while (v[vl]) vl++;
                emit(out, &w, v, 0, vl);
                continue;
            }
            if (name_is(&s[ns], nl, "kernelopts") ||
                name_is(&s[ns], nl, "tuned_params") ||
                name_is(&s[ns], nl, "tuned_initrd"))
                continue;
        }
        emit(out, &w, s, start, r);
    }
    if (out) out[w] = 0;
    return w;
}

/* Expands GRUB variables in a BLS "options" or "initrd" value the way GRUB
 * would. Only a whole token outside quotes is a variable ("$name" or
 * "${name}"): it takes its grubenv value if defined, is dropped if it is an
 * unset Fedora placeholder (kernelopts, tuned_params, tuned_initrd), and is
 * kept as-is otherwise. Returns a new space-joined string, NULL on OOM. */
CHAR16* bls_expand(const CHAR16 *s, const bls_env_t *env) {
    UINTN n = expand_into(s, env, NULL);
    CHAR16 *out = efi_allocate_pool((n + 1) * sizeof(CHAR16));
    if (out) expand_into(s, env, out);
    return out;
}

/* Splits an expanded "initrd" value into paths (GRUB takes several per line),
 * removes quoting, turns '/' into '\' and joins them with VISOR_INITRD_SEP.
 * Returns NULL when there is no path or on OOM. */
CHAR16* bls_initrd_list(const CHAR16 *s) {
    UINTN len = 0; while (s[len]) len++;
    CHAR16 *out = efi_allocate_pool((len + 1) * sizeof(CHAR16));
    if (!out) return NULL;
    UINTN r = 0, w = 0;
    while (s[r]) {
        while (is_ws(s[r])) r++;
        if (!s[r]) break;
        UINTN end = token_end(s, r);
        if (w) out[w++] = VISOR_INITRD_SEP;
        while (r < end) {
            CHAR16 c = s[r++];
            if (c == '"') continue;
            if (c == '\\' && r < end) c = s[r++];
            out[w++] = (c == '/') ? '\\' : c;
        }
    }
    out[w] = 0;
    if (!w) { efi_free_pool(out); return NULL; }
    return out;
}

/* Version compare for sorting deployments: numeric runs compare as numbers
 * ("7.3.10" > "7.3.4") and '~' sorts before anything, even the end of the
 * string ("6.12~rc1" < "6.12"), as the BLS/UAPI version rules ask.
 * Returns <0, 0, >0 like strcmp. */
int bls_vercmp(const CHAR16 *a, const CHAR16 *b) {
    for (;;) {
        if (*a == '~' || *b == '~') {
            if (*a != '~') return 1;
            if (*b != '~') return -1;
            a++; b++;
            continue;
        }
        if (!*a || !*b) break;
        if (*a >= '0' && *a <= '9' && *b >= '0' && *b <= '9') {
            while (*a == '0') a++;
            while (*b == '0') b++;
            UINTN la = 0, lb = 0;
            while (a[la] >= '0' && a[la] <= '9') la++;
            while (b[lb] >= '0' && b[lb] <= '9') lb++;
            if (la != lb) return la < lb ? -1 : 1;
            for (UINTN i = 0; i < la; i++)
                if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
            a += la; b += lb;
        } else {
            if (*a != *b) return *a < *b ? -1 : 1;
            a++; b++;
        }
    }
    return *a ? 1 : (*b ? -1 : 0);
}
