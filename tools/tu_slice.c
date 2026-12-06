/* tu_slice.c -- reuse a compiled object while the declarations its source
 * uses stay the same.
 *
 *   tu_slice cc CC ARG... -c SRC.c -o OUT.o
 *       Run the compile, or copy OUT.o from the cache.
 *   cc -E SRC.c | tu_slice key [--ident STR] [--counter-prefix P]... [--emit OUT.i] [--stats]
 *       Print the hash the cache keys on.
 *   tu_slice prune [DAYS]
 *       Drop cache entries unused for DAYS days (default 14).
 *
 * Every generated program includes lib/spinel_rt.h and uses a small part of
 * it. sccache and ccache key an object on the whole preprocessed text, so one
 * changed line in a runtime header recompiles every program. The key here is
 * the SHA-256 of the top-level declarations that the program's own code can
 * reach by name, so the same change recompiles the programs that use what
 * changed. Only the compile is skipped: the object is still linked against
 * the current runtime, and the program still runs.
 *
 * The slice. The preprocessed input is cut into top-level items: a
 * declaration ending in ';', a function definition ending in its '}', or a
 * #pragma line. An item is kept when
 *   - it comes from the main file (the first file the line markers name);
 *   - it is a root: a #pragma, a top-level asm, an item whose attributes give
 *     an unreferenced declaration an effect (constructor, destructor, used,
 *     alias, ifunc, section, weak, weakref, retain), a definition with
 *     external linkage, a function declared both with and without `inline`
 *     (clang emits one at -O0 whether or not it is called), or an item this
 *     parser cannot name;
 *   - it declares a name that a kept item mentions. Every identifier token of
 *     a kept item counts as a mention, whatever its role (a field or a label
 *     with the name of a function keeps that function), and so does every
 *     word inside a string literal (alias("f") and asm text name symbols
 *     that way). Every item that declares the name is kept, in the order of
 *     the input.
 * A declaration that nothing kept mentions is one the compiler parses and
 * drops, so the kept items compile to the object the whole input compiles
 * to. `make tu-slice-test` checks exactly that on programs of the corpus:
 * --emit writes the kept items, and the test compiles both and compares the
 * objects byte for byte.
 *
 * --counter-prefix P names identifiers that __COUNTER__ numbers (P followed by
 * digits, such as sp_gc.h's _sp_gcr_12): block-scope names whose number
 * shifts whenever a macro use is added before them. In the hash each becomes
 * P and its rank among such names in its own item. The input is refused when
 * one of them is used in two items, is declared at top level, or is called,
 * since the renaming is only a renaming for a name that lives inside one
 * item. The cc mode passes the prefixes in COUNTER_PREFIXES below.
 *
 * The cc mode's key also covers the compiler ($TU_SLICE_CC_ID, else what
 * `CC --version` prints), the machine (uname), the macOS target version in
 * the environment, and every argument except the output path and a
 * precompiled header's path. A declaration that no program uses is in no
 * key, so an error in one is reported where the header itself is compiled
 * (the precompiled header, the runtime archive), not by a cached program. It compiles uncached when
 * GATE_CACHE=0, when the command is not one plain `-c SRC.c -o OUT`, when a
 * flag ties the object to this machine or adds an output (-march=native, -g,
 * -MD, coverage), under gcc at -O0, or when the input cannot be sliced. Entries are gzip files
 * in $OBJ_CACHE_DIR (build/obj-cache), written by rename. $TU_SLICE_LOG
 * names a file that gets one word per compile: same, hit, miss or uncached.
 *
 * $TU_SLICE_FP, when the caller sets it, is its fingerprint of every file
 * the compile can read besides SRC. The key of each compile is remembered
 * under (SRC's text, the fingerprint, the command), so a compile of the same
 * text under the same fingerprint copies the object without preprocessing
 * (same). With it gcc at -O0 is cached too, under that exact key alone.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ---- SHA-256 ---- */
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } Sha;
static const uint32_t SHA_K[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(Sha *s, const unsigned char *p) {
  uint32_t w[64], a, b, c, d, e, f, g, h;
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i];
    uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}
static void sha_init(Sha *s) {
  static const uint32_t iv[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
  memcpy(s->h, iv, sizeof iv); s->len = 0; s->n = 0;
}
static void sha_add(Sha *s, const char *p, size_t n) {
  s->len += n;
  while (n > 0) {
    size_t k = 64 - s->n; if (k > n) k = n;
    memcpy(s->buf + s->n, p, k); s->n += k; p += k; n -= k;
    if (s->n == 64) { sha_block(s, s->buf); s->n = 0; }
  }
}
static void sha_hex(Sha *s, char out[65]) {
  uint64_t bits = s->len * 8; unsigned char pad[72]; size_t k = 0;
  pad[k++] = 0x80;
  while ((s->n + k) % 64 != 56) pad[k++] = 0;
  for (int i = 7; i >= 0; i--) pad[k++] = (unsigned char)(bits >> (8 * i));
  sha_add(s, (const char *)pad, k);
  for (int i = 0; i < 8; i++) sprintf(out + 8 * i, "%08x", s->h[i]);
}

/* ---- tokens, names, items ---- */
enum { T_PUNCT, T_IDENT, T_KEYWORD, T_OTHER, T_PRAGMA };
typedef struct { const char *s; int len; int name; unsigned char kind; unsigned char attrkw; unsigned char counter; } Tok;
typedef struct { int t0, t1; unsigned char main_file, root, need; } Item;

static Tok *toks; static int ntoks, captoks;
static Item *items; static int nitems, capitems;

/* kw: 0 an identifier, 1 a keyword, 2 a keyword whose parenthesis is not a
 * declarator. counter: 1 + the index of its --counter-prefix, or 0. */
typedef struct { const char *s; int len; int first_def, counter_item; unsigned char seen, kw, root_attr, counter, classified, fn_inline, fn_plain; } Name;
static Name *names; static int nnames, capnames;
static int *name_tab; static int name_tab_size;
typedef struct { int name, item, next; } Def;
static Def *defs; static int ndefs, capdefs;

/* In the cc mode a refused input is not an error: the compile runs uncached. */
static jmp_buf *refuse_to;
static void die(const char *msg) {
  if (refuse_to) longjmp(*refuse_to, 1);
  fprintf(stderr, "tu_slice: %s\n", msg); exit(1);
}
static void *grow(void *p, int *cap, int need, size_t size) {
  if (need <= *cap) return p;
  int n = *cap ? *cap * 2 : 1024; while (n < need) n *= 2;
  p = realloc(p, (size_t)n * size); if (!p) die("out of memory");
  *cap = n; return p;
}

static int name_id(const char *s, int len) {
  if (nnames * 2 >= name_tab_size) {
    int old = name_tab_size; name_tab_size = old ? old * 2 : 1 << 15;
    free(name_tab); name_tab = malloc((size_t)name_tab_size * sizeof(int));
    if (!name_tab) die("out of memory");
    for (int i = 0; i < name_tab_size; i++) name_tab[i] = -1;
    for (int i = 0; i < nnames; i++) {
      uint32_t h = 2166136261u;
      for (int k = 0; k < names[i].len; k++) h = (h ^ (unsigned char)names[i].s[k]) * 16777619u;
      uint32_t j = h & (uint32_t)(name_tab_size - 1);
      while (name_tab[j] >= 0) j = (j + 1) & (uint32_t)(name_tab_size - 1);
      name_tab[j] = i;
    }
  }
  uint32_t h = 2166136261u;
  for (int k = 0; k < len; k++) h = (h ^ (unsigned char)s[k]) * 16777619u;
  uint32_t j = h & (uint32_t)(name_tab_size - 1);
  while (name_tab[j] >= 0) {
    Name *n = &names[name_tab[j]];
    if (n->len == len && memcmp(n->s, s, (size_t)len) == 0) return name_tab[j];
    j = (j + 1) & (uint32_t)(name_tab_size - 1);
  }
  names = grow(names, &capnames, nnames + 1, sizeof(Name));
  names[nnames] = (Name){ s, len, -1, -1, 0, 0, 0, 0, 0, 0, 0 };
  name_tab[j] = nnames;
  return nnames++;
}

static int find_name(const char *s, int len) {
  if (!name_tab_size) return -1;
  uint32_t h = 2166136261u;
  for (int k = 0; k < len; k++) h = (h ^ (unsigned char)s[k]) * 16777619u;
  uint32_t j = h & (uint32_t)(name_tab_size - 1);
  while (name_tab[j] >= 0) {
    Name *n = &names[name_tab[j]];
    if (n->len == len && memcmp(n->s, s, (size_t)len) == 0) return name_tab[j];
    j = (j + 1) & (uint32_t)(name_tab_size - 1);
  }
  return -1;
}

static const char *const KEYWORDS[] = {
  "auto","break","case","char","const","continue","default","do","double","else","enum","extern","float",
  "for","goto","if","inline","int","long","register","restrict","return","short","signed","sizeof",
  "static","struct","switch","typedef","union","unsigned","void","volatile","while",
  "_Bool","_Complex","_Imaginary","_Alignas","_Alignof","_Atomic","_Generic","_Noreturn",
  "_Static_assert","_Thread_local","__thread","__inline","__inline__","__const","__const__",
  "__restrict","__restrict__","__volatile__","__signed__","__extension__","__attribute__",
  "__attribute","__asm__","__asm","asm","__typeof__","__typeof","typeof","__alignof__",
  "__alignof","__label__","__builtin_va_list","__int128","_Float128","__float128",
  "_Float32","_Float64","_Float32x","_Float64x","__auto_type","__declspec","_Nonnull",
  "_Nullable","_Null_unspecified","__nonnull","__nullable", 0 };
/* a keyword whose parenthesis is not a declarator */
static const char *const ATTR_KEYWORDS[] = {
  "__attribute__","__attribute","__asm__","__asm","asm","__typeof__","__typeof","typeof",
  "_Alignas","__alignof__","__alignof","_Alignof","__declspec","_Static_assert","sizeof", 0 };
static const char *const ROOT_ATTRS[] = {
  "constructor","destructor","used","alias","ifunc","section","weak","weakref","retain",
  "__constructor__","__destructor__","__used__","__alias__","__ifunc__","__section__","__weak__",
  "__weakref__","__retain__", 0 };

static int in_list(const char *const *list, const char *s, int len) {
  for (int i = 0; list[i]; i++)
    if ((int)strlen(list[i]) == len && memcmp(list[i], s, (size_t)len) == 0) return 1;
  return 0;
}
static int tok_is(const Tok *t, const char *s) {
  return t->len == (int)strlen(s) && memcmp(t->s, s, (size_t)t->len) == 0;
}
static int tok_ch(int i) { return i >= 0 && i < ntoks && toks[i].len == 1 ? toks[i].s[0] : 0; }

static const char *counter_prefix[8]; static int ncounter;
static int emit_stats;

static void add_tok(const char *s, int len, int kind) {
  toks = grow(toks, &captoks, ntoks + 1, sizeof(Tok));
  Tok *t = &toks[ntoks++];
  t->s = s; t->len = len; t->kind = (unsigned char)kind; t->name = -1; t->attrkw = 0; t->counter = 0;
  if (kind != T_IDENT) return;
  int id = name_id(s, len);
  Name *n = &names[id];
  if (!n->classified) {
    n->classified = 1;
    if (in_list(KEYWORDS, s, len)) n->kw = (unsigned char)(1 + in_list(ATTR_KEYWORDS, s, len));
    n->root_attr = (unsigned char)in_list(ROOT_ATTRS, s, len);
    for (int i = 0; i < ncounter && !n->kw; i++) {
      int pl = (int)strlen(counter_prefix[i]);
      if (len > pl && memcmp(s, counter_prefix[i], (size_t)pl) == 0) {
        int k = pl; while (k < len && isdigit((unsigned char)s[k])) k++;
        if (k == len) n->counter = (unsigned char)(i + 1);
      }
    }
  }
  t->name = id;
  if (n->kw) { t->kind = T_KEYWORD; t->attrkw = (unsigned char)(n->kw == 2); }
  t->counter = n->counter;
}

static void add_def(int name, int item) {
  for (int d = names[name].first_def; d >= 0; d = defs[d].next) if (defs[d].item == item) return;
  defs = grow(defs, &capdefs, ndefs + 1, sizeof(Def));
  defs[ndefs] = (Def){ name, item, names[name].first_def };
  names[name].first_def = ndefs++;
}

/* The '(' matching the ')' at token i, or -1. */
static int open_of(int i, int lo) {
  int d = 0;
  for (; i >= lo; i--) {
    int c = tok_ch(i);
    if (c == ')') d++; else if (c == '(') { if (--d == 0) return i; }
  }
  return -1;
}

/* What the '{' at token i opens, read from what stands before it: 'f' a
 * function body, 's' a struct or union, 'e' an enum, 0 anything else. */
static int brace_kind(int i, int lo) {
  int k = i - 1;
  if (k < lo) return 0;
  if (tok_ch(k) == ')') {
    int o = open_of(k, lo);
    if (o < 0) return 0;
    /* an attribute between struct/union/enum and the brace */
    if (o - 1 >= lo && toks[o - 1].attrkw && o - 2 >= lo && toks[o - 2].kind == T_KEYWORD) {
      if (tok_is(&toks[o - 2], "struct") || tok_is(&toks[o - 2], "union")) return 's';
      if (tok_is(&toks[o - 2], "enum")) return 'e';
    }
    return 'f';
  }
  if (toks[k].kind == T_IDENT) k--;                 /* the tag */
  while (k >= lo && tok_ch(k) == ')') {             /* attributes before the tag */
    int o = open_of(k, lo);
    if (o < 1 || !toks[o - 1].attrkw) return 0;
    k = o - 2;
  }
  if (k < lo || toks[k].kind != T_KEYWORD) return 0;
  if (tok_is(&toks[k], "struct") || tok_is(&toks[k], "union")) return 's';
  if (tok_is(&toks[k], "enum")) return 'e';
  return 0;
}

/* Record the names item `it` declares; decide whether it is a root. */
static void analyze(int it) {
  Item *I = &items[it];
  int lo = I->t0, hi = I->t1;
  if (toks[lo].kind == T_PRAGMA) { I->root = 1; return; }
  enum { C_DECL, C_OPAQUE, C_ENUM, C_BODY };
  unsigned char stack[256]; int sp = 0; stack[0] = C_DECL;
  int skip_init = 0, has_static = 0, has_extern = 0, has_typedef = 0, has_inline = 0;
  int is_fundef = 0, has_proto = 0, ndecl = 0;
  if (toks[lo].kind == T_KEYWORD && (tok_is(&toks[lo], "__asm__") || tok_is(&toks[lo], "asm") || tok_is(&toks[lo], "__asm")))
    I->root = 1;
  for (int i = lo; i < hi; i++) {
    Tok *t = &toks[i];
    int c = t->len == 1 ? t->s[0] : 0;
    if (t->kind == T_PRAGMA) { I->root = 1; continue; }
    if (t->kind == T_IDENT && names[t->name].root_attr) {
      /* inside an attribute: __attribute__ stands before it in this declarator */
      for (int j = i - 1; j >= lo && j >= i - 64; j--) {
        if (toks[j].attrkw && (tok_is(&toks[j], "__attribute__") || tok_is(&toks[j], "__attribute"))) { I->root = 1; break; }
        int cj = tok_ch(j);
        if (cj == ';' || cj == '{' || cj == '}') break;
      }
    }
    if (sp == 0) {
      if (t->kind == T_KEYWORD) {
        if (tok_is(t, "static")) has_static = 1;
        else if (tok_is(t, "extern")) has_extern = 1;
        else if (tok_is(t, "typedef")) has_typedef = 1;
        else if (tok_is(t, "inline") || tok_is(t, "__inline") || tok_is(t, "__inline__")) has_inline = 1;
      }
      if (c == '=') { skip_init = 1; continue; }
      if (skip_init && (c == ',' || c == ';')) { skip_init = 0; continue; }
    }
    int ctx = stack[sp];
    if (c == '(' || c == '[' || c == '{') {
      int push = C_OPAQUE;
      if (ctx == C_DECL && !skip_init) {
        if (c == '(') {
          int pa = i > lo && toks[i - 1].attrkw;
          int nc = tok_ch(i + 1);
          int na = i + 1 < hi && toks[i + 1].attrkw;
          if (!pa && (nc == '*' || nc == '(' || nc == '^' || na)) push = C_DECL;
          else if (!pa && i > lo && toks[i - 1].kind == T_IDENT) has_proto = 1;
        } else if (c == '{') {
          int k = brace_kind(i, lo);
          if (k == 'e') push = C_ENUM;
          else if (k == 'f' && sp == 0) { push = C_BODY; is_fundef = 1; }
          if ((k == 's' || k == 'e') && i > lo && toks[i - 1].kind == T_IDENT) { add_def(toks[i - 1].name, it); ndecl++; }
        }
      }
      if (sp + 1 >= (int)sizeof stack) { I->root = 1; return; }    /* too deep to read: keep it */
      stack[++sp] = (unsigned char)push;
      continue;
    }
    if (c == ')' || c == ']' || c == '}') { if (sp > 0) sp--; continue; }
    if (ctx == C_ENUM) {
      int pc = tok_ch(i - 1);
      if (t->kind == T_IDENT && (pc == '{' || pc == ',')) { add_def(t->name, it); ndecl++; }
      continue;
    }
    if (ctx != C_DECL || skip_init) continue;
    if (t->kind == T_IDENT) {
      int nc = tok_ch(i + 1);
      int na = i + 1 < hi && toks[i + 1].attrkw;
      if (i + 1 >= hi || nc == '(' || nc == ')' || nc == '[' || nc == ',' || nc == ';' || nc == '=' || nc == ':' || na) {
        add_def(t->name, it); ndecl++;
      }
    }
  }
  if (ndecl == 0) I->root = 1;
  /* note which of a function's declarations say `inline` (see slice()) */
  if (!has_typedef && (is_fundef || has_proto))
    for (int d = ndefs - 1; d >= 0 && defs[d].item == it; d--) {
      if (has_inline) names[defs[d].name].fn_inline = 1; else names[defs[d].name].fn_plain = 1;
    }
  /* A definition with external linkage is emitted whether or not this file
   * uses it, and another object may. `extern inline` is the gnu_inline form
   * the C library uses: no definition is emitted for it. */
  if (!has_typedef && !has_static) {
    if (is_fundef) { if (!(has_extern && has_inline)) I->root = 1; }
    else if (!has_extern && !has_proto) {
      int pure_type = 0;
      if (toks[lo].kind == T_KEYWORD && (tok_is(&toks[lo], "struct") || tok_is(&toks[lo], "union") || tok_is(&toks[lo], "enum")))
        pure_type = hi - lo <= 3 || tok_ch(hi - 2) == '}';
      if (!pure_type) I->root = 1;
    }
  }
}

static char *read_all(FILE *f, size_t *len) {
  size_t cap = 1 << 20, n = 0; char *b = malloc(cap);
  if (!b) die("out of memory");
  for (;;) {
    size_t r = fread(b + n, 1, cap - n - 1, f);
    n += r;
    if (r == 0) break;
    if (cap - n < 4096) { cap *= 2; b = realloc(b, cap); if (!b) die("out of memory"); }
  }
  b[n] = 0; *len = n; return b;
}

/* Keep every item that declares name n. */
static void mention(int n, int *work, int *nwork) {
  if (names[n].seen) return;
  names[n].seen = 1;
  for (int d = names[n].first_def; d >= 0; d = defs[d].next) {
    int j = defs[d].item;
    if (!items[j].need) { items[j].need = 1; work[(*nwork)++] = j; }
  }
}

/* The hash of the kept items of the preprocessed text src[0..len). */
static void slice(char *src, size_t len, const char *ident, const char *emit, char hex[65]) {
  const char *main_file = 0; int main_len = 0, in_main = 1;
  const char *first_marker = 0; int first_marker_len = 0;
  int dp = 0, db = 0, dk = 0, start = 0, fun_brace = 0, item_main = 1, saw_eq = 0;
  char *p = src, *end = src + len;
  while (p < end) {
    char *eol = memchr(p, '\n', (size_t)(end - p)); if (!eol) eol = end;
    char *q = p; while (q < eol && (*q == ' ' || *q == '\t')) q++;
    if (q < eol && *q == '#') {
      q++; while (q < eol && (*q == ' ' || *q == '\t')) q++;
      if (eol - q >= 6 && !memcmp(q, "pragma", 6)) {
        /* a pragma inside an item stays in it; between items it is its own item */
        char *e = eol; while (e > p && (e[-1] == '\r' || e[-1] == ' ')) e--;
        add_tok(p, (int)(e - p), T_PRAGMA);
        if (ntoks - 1 == start) {
          items = grow(items, &capitems, nitems + 1, sizeof(Item));
          items[nitems++] = (Item){ start, ntoks, (unsigned char)in_main, 1, 0 };
          start = ntoks;
        }
      } else {
        if (eol - q >= 4 && !memcmp(q, "line", 4)) q += 4;
        while (q < eol && (*q == ' ' || *q == '\t')) q++;
        if (q < eol && isdigit((unsigned char)*q)) {
          while (q < eol && isdigit((unsigned char)*q)) q++;
          while (q < eol && (*q == ' ' || *q == '\t')) q++;
          if (q < eol && *q == '"') {
            char *f = ++q;
            while (q < eol && *q != '"') { if (*q == '\\' && q + 1 < eol) q++; q++; }
            int fl = (int)(q - f);
            /* gcc's "<built-in>" and "<command-line>" come before the file's own text */
            if (!main_file && !(fl > 0 && f[0] == '<')) {
              main_file = f; main_len = fl; first_marker = p; first_marker_len = (int)(eol - p);
            }
            in_main = main_file && fl == main_len && !memcmp(f, main_file, (size_t)fl);
          }
        }
      }
      p = eol < end ? eol + 1 : end;
      continue;
    }
    q = p;
    while (q < eol) {
      unsigned char ch = (unsigned char)*q;
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\f' || ch == '\v') { q++; continue; }
      char *t0 = q; int kind = T_PUNCT;
      char *lit = q;
      /* an encoding prefix belongs to the literal after it */
      if (*lit == 'L' || *lit == 'U') lit++;
      else if (*lit == 'u') { lit++; if (lit < eol && *lit == '8') lit++; }
      if (lit < eol && (*lit == '"' || *lit == '\'')) {
        char quote = *lit; char *r = lit + 1;
        while (r < eol && *r != quote) { if (*r == '\\' && r + 1 < eol) r++; r++; }
        if (r >= eol) die("unterminated literal");
        q = r + 1; kind = T_OTHER;
      } else if (isalpha(ch) || ch == '_' || ch == '$') {
        while (q < eol && (isalnum((unsigned char)*q) || *q == '_' || *q == '$')) q++;
        kind = T_IDENT;
      } else if (isdigit(ch) || (ch == '.' && q + 1 < eol && isdigit((unsigned char)q[1]))) {
        q++;
        while (q < eol) {
          if ((*q == 'e' || *q == 'E' || *q == 'p' || *q == 'P') && q + 1 < eol && (q[1] == '+' || q[1] == '-')) q += 2;
          else if (isalnum((unsigned char)*q) || *q == '_' || *q == '.') q++;
          else break;
        }
        kind = T_OTHER;
      } else {
        /* multi-character punctuators stay whole, so that --emit can put a
         * space between any two tokens */
        static const char *const PUNCT[] = { "...", "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==",
          "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##", 0 };
        int pl = 1;
        for (int i = 0; PUNCT[i]; i++) {
          int l = (int)strlen(PUNCT[i]);
          if (eol - q >= l && !memcmp(q, PUNCT[i], (size_t)l)) { pl = l; break; }
        }
        q += pl;
      }
      if (ntoks == start) { item_main = 0; saw_eq = 0; fun_brace = 0; }
      if (in_main) item_main = 1;
      add_tok(t0, (int)(q - t0), kind);
      if (kind != T_PUNCT || q - t0 != 1) continue;
      switch (*t0) {
      case '=': if (dp == 0 && db == 0 && dk == 0) saw_eq = 1; break;
      case '(': dp++; break;
      case ')': dp--; break;
      case '[': dk++; break;
      case ']': dk--; break;
      case '{':
        if (dp == 0 && dk == 0 && db == 0) fun_brace = !saw_eq && brace_kind(ntoks - 1, start) == 'f';
        db++; break;
      case '}': db--; break;
      }
      if (dp < 0 || db < 0 || dk < 0) die("unbalanced brackets");
      if (dp == 0 && db == 0 && dk == 0 && (*t0 == ';' || (*t0 == '}' && fun_brace))) {
        if (ntoks - start > 1 || *t0 != ';') {
          items = grow(items, &capitems, nitems + 1, sizeof(Item));
          items[nitems++] = (Item){ start, ntoks, (unsigned char)item_main, 0, 0 };
        } else ntoks = start;                     /* a stray ';' */
        start = ntoks;
      }
    }
    p = eol < end ? eol + 1 : end;
  }
  if (ntoks != start) die("unterminated item");
  if (!main_file) die("no line markers: not preprocessor output");

  for (int i = 0; i < nitems; i++) analyze(i);

  /* clang at -O0 emits a static function that nothing calls when one of its
   * declarations says `inline` and another does not (lib/spinel_rt.h declares
   * sp_PolyArray_push that way). Keep every function declared both ways. */
  for (int d = 0; d < ndefs; d++)
    if (names[defs[d].name].fn_inline && names[defs[d].name].fn_plain) items[defs[d].item].root = 1;

  /* counter names: each lives in one item, is not declared at top level, is not called */
  for (int i = 0; i < nitems; i++)
    for (int k = items[i].t0; k < items[i].t1; k++) {
      Tok *t = &toks[k];
      if (!t->counter) continue;
      Name *n = &names[t->name];
      if (n->first_def >= 0 || tok_ch(k + 1) == '(' || (n->counter_item >= 0 && n->counter_item != i))
        die("a counter-numbered name is used outside one item");
      n->counter_item = i;
    }

  /* reachability by name */
  int *work = malloc((size_t)(nitems + 1) * sizeof(int)); int nwork = 0;
  if (!work) die("out of memory");
  for (int i = 0; i < nitems; i++)
    if (items[i].main_file || items[i].root) { items[i].need = 1; work[nwork++] = i; }
  while (nwork > 0) {
    Item *I = &items[work[--nwork]];
    for (int k = I->t0; k < I->t1; k++) {
      Tok *t = &toks[k];
      if (t->kind == T_IDENT) mention(t->name, work, &nwork);
      else if (t->kind == T_OTHER && t->s[t->len - 1] == '"') {
        /* alias("f"), ifunc("f") and asm text name a symbol in a string */
        const char *c = memchr(t->s, '"', (size_t)t->len) + 1, *e = t->s + t->len - 1;
        while (c < e) {
          if (isalpha((unsigned char)*c) || *c == '_') {
            const char *w = c;
            while (c < e && (isalnum((unsigned char)*c) || *c == '_')) c++;
            int n = find_name(w, (int)(c - w));
            if (n >= 0) mention(n, work, &nwork);
          } else c++;
        }
      }
    }
  }

  Sha sha; sha_init(&sha);
  sha_add(&sha, ident, strlen(ident)); sha_add(&sha, "\n", 1);
  FILE *out = 0;
  if (emit) {
    out = fopen(emit, "w"); if (!out) die("cannot write the --emit file");
    fwrite(first_marker, 1, (size_t)first_marker_len, out); fputc('\n', out);
  }
  int nneed = 0;
  int *rank = calloc((size_t)nnames + 1, sizeof(int));
  if (!rank) die("out of memory");
  for (int i = 0; i < nitems; i++) {
    Item *I = &items[i];
    if (!I->need) continue;
    nneed++;
    int next_rank = 0;
    for (int k = I->t0; k < I->t1; k++) {
      Tok *t = &toks[k];
      if (t->counter) {
        /* the prefix and the name's rank in this item, in place of its number */
        if (rank[t->name] == 0) rank[t->name] = ++next_rank;
        char buf[32]; int bl = snprintf(buf, sizeof buf, "@%d", rank[t->name]);
        sha_add(&sha, counter_prefix[t->counter - 1], strlen(counter_prefix[t->counter - 1]));
        sha_add(&sha, buf, (size_t)bl);
      } else sha_add(&sha, t->s, (size_t)t->len);
      sha_add(&sha, t->kind == T_PRAGMA ? "\n" : " ", 1);
      if (out) {
        if (t->kind == T_PRAGMA) { fputc('\n', out); fwrite(t->s, 1, (size_t)t->len, out); fputc('\n', out); }
        else { fwrite(t->s, 1, (size_t)t->len, out); fputc(' ', out); }
      }
    }
    for (int k = I->t0; k < I->t1; k++) if (toks[k].counter) rank[toks[k].name] = 0;
    sha_add(&sha, "\n", 1);
    if (out) fputc('\n', out);
  }
  if (out && fclose(out) != 0) die("cannot write the --emit file");
  sha_hex(&sha, hex);
  if (emit_stats) fprintf(stderr, "tu_slice: kept %d of %d items\n", nneed, nitems);
}

/* ---- the cc mode ---- */
static const char *const COUNTER_PREFIXES[] = { "_sp_gcr_", 0 };

/* Run argv with its stdin/stdout on the given descriptors (-1: inherited). */
static int run(char **argv, int in_fd, int out_fd) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    if (in_fd >= 0) dup2(in_fd, 0);
    if (out_fd >= 0) dup2(out_fd, 1);
    execvp(argv[0], argv);
    _exit(127);
  }
  int st;
  while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

/* What argv prints on stdout, or 0 when it fails. */
static char *capture(char **argv, size_t *len) {
  int fd[2];
  if (pipe(fd) < 0) return 0;
  pid_t pid = fork();
  if (pid < 0) { close(fd[0]); close(fd[1]); return 0; }
  if (pid == 0) {
    close(fd[0]); dup2(fd[1], 1); close(fd[1]);
    execvp(argv[0], argv);
    _exit(127);
  }
  close(fd[1]);
  FILE *f = fdopen(fd[0], "r");
  char *text = f ? read_all(f, len) : 0;
  if (f) fclose(f);
  int st;
  while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) return 0;
  return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? text : 0;
}

/* $TU_SLICE_LOG names a file that gets one word per compile: hit, miss, or
 * uncached. `sort | uniq -c` on it says what a run reused. */
static void note(const char *word) {
  const char *log = getenv("TU_SLICE_LOG");
  if (!log || !*log) return;
  int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd < 0) return;
  char line[16]; int n = snprintf(line, sizeof line, "%s\n", word);
  if (write(fd, line, (size_t)n) < 0) { /* a lost count is not an error */ }
  close(fd);
}

/* slice(), with a refused input reported as 0 */
static int try_slice(char *text, size_t len, const char *ident, char hex[65]) {
  jmp_buf refused;
  for (int i = 0; COUNTER_PREFIXES[i] && ncounter < 8; i++) counter_prefix[ncounter++] = COUNTER_PREFIXES[i];
  refuse_to = &refused;
  if (setjmp(refused)) { refuse_to = 0; return 0; }
  slice(text, len, ident, 0, hex);
  refuse_to = 0;
  return 1;
}

static int ends_with(const char *s, const char *suffix) {
  size_t n = strlen(s), m = strlen(suffix);
  return n >= m && !strcmp(s + n - m, suffix);
}

/* the object cache: DIR/<key>.gz is an object, DIR/<key>.same names the key
 * of the object the same text compiled to */
static int fetch(const char *dir, const char *hex, const char *out) {
  char path[4096];
  if (snprintf(path, sizeof path, "%s/%s.gz", dir, hex) >= (int)sizeof path) return 0;
  int in = open(path, O_RDONLY);
  if (in < 0) return 0;
  int o = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  char *gunzip[] = { "gzip", "-dc", 0 };
  int ok = o >= 0 && run(gunzip, in, o) == 0;
  close(in); if (o >= 0) close(o);
  if (ok) utimes(path, 0);
  return ok;
}

static void store(const char *dir, const char *hex, const char *obj) {
  char path[4096], tmp[4096];
  if (snprintf(path, sizeof path, "%s/%s.gz", dir, hex) >= (int)sizeof path ||
      snprintf(tmp, sizeof tmp, "%s/.tmp.%ld.%s", dir, (long)getpid(), hex) >= (int)sizeof tmp) return;
  mkdir(dir, 0777);
  int in = open(obj, O_RDONLY);
  int o = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  char *gz[] = { "gzip", "-1", "-c", 0 };
  if (in >= 0 && o >= 0 && run(gz, in, o) == 0 && close(o) == 0) rename(tmp, path);
  else { if (o >= 0) close(o); unlink(tmp); }
  if (in >= 0) close(in);
}

static int alias_read(const char *dir, const char *same, char hex[65]) {
  char path[4096];
  if (snprintf(path, sizeof path, "%s/%s.same", dir, same) >= (int)sizeof path) return 0;
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  int ok = fread(hex, 1, 64, f) == 64;
  fclose(f);
  hex[64] = 0;
  for (int i = 0; ok && i < 64; i++) ok = (hex[i] >= '0' && hex[i] <= '9') || (hex[i] >= 'a' && hex[i] <= 'f');
  if (ok) utimes(path, 0);
  return ok;
}

static void alias_write(const char *dir, const char *same, const char *hex) {
  char path[4096], tmp[4096];
  if (snprintf(path, sizeof path, "%s/%s.same", dir, same) >= (int)sizeof path ||
      snprintf(tmp, sizeof tmp, "%s/.tmp.%ld.%s.same", dir, (long)getpid(), same) >= (int)sizeof tmp) return;
  mkdir(dir, 0777);
  FILE *f = fopen(tmp, "w");
  if (!f) return;
  int ok = fwrite(hex, 1, 64, f) == 64;
  if (fclose(f) == 0 && ok) rename(tmp, path); else unlink(tmp);
}

static int cc_mode(int argc, char **argv) {
  const char *off = getenv("GATE_CACHE");
  const char *src = 0, *out = 0, *opt = "-O0";
  int compile = 0, plain = 1;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "-c")) compile = 1;
    else if (!strncmp(a, "-O", 2)) opt = a;
    else if (!strcmp(a, "-o") && i + 1 < argc) out = argv[++i];
    else if (!strcmp(a, "-include-pch") && i + 1 < argc) i++;
    else if (!strcmp(a, "-march=native") || !strcmp(a, "-mtune=native") || !strcmp(a, "-mcpu=native")) plain = 0;
    else if (!strcmp(a, "-E") || !strcmp(a, "-S") || !strncmp(a, "-M", 2) || !strncmp(a, "-g", 2) ||
             !strcmp(a, "-save-temps") || !strncmp(a, "-fprofile-", 10) || !strcmp(a, "--coverage") || a[0] == '@') plain = 0;
    else if (a[0] != '-' && ends_with(a, ".c")) { if (src) plain = 0; src = a; }
  }
  if ((off && !strcmp(off, "0")) || !compile || !plain || !src || !out) { note("uncached"); execvp(argv[0], argv); return 127; }

  /* the same command with -E in place of `-c` and `-o OUT`, and no precompiled
   * header: clang's -include-pch leaves the header out of the preprocessed
   * text, and gcc reads the textual header under -E anyway */
  char **eargv = calloc((size_t)argc + 2, sizeof(char *));
  size_t ident_cap = 8192, ident_len = 0;
  for (int i = 0; i < argc; i++) ident_cap += strlen(argv[i]) + 1;
  struct utsname un;
  const char *ccid = getenv("TU_SLICE_CC_ID");
  char *ccid_own = 0;
  if (!ccid || !*ccid) {
    /* `sccache cc`: the compiler is the second word */
    int words = strstr(argv[0], "ccache") && argc > 1 ? 2 : 1;
    char *vargv[4] = { argv[0], words == 2 ? argv[1] : "--version", words == 2 ? "--version" : 0, 0 };
    size_t vlen; ccid_own = capture(vargv, &vlen);
    ccid = ccid_own;
  }
  if (!eargv || !ccid || uname(&un) != 0) { execvp(argv[0], argv); return 127; }
  ident_cap += strlen(ccid) + sizeof un;
  char *ident = malloc(ident_cap);
  if (!ident) { execvp(argv[0], argv); return 127; }
  ident_len += (size_t)sprintf(ident, "tu_slice cc 1\n%s %s\n%s\n", un.sysname, un.machine, ccid);
  /* what the environment adds to an object: the macOS target version */
  static const char *const ENV[] = { "MACOSX_DEPLOYMENT_TARGET", "SDKROOT", 0 };
  for (int i = 0; ENV[i]; i++) {
    const char *v = getenv(ENV[i]);
    ident_len += (size_t)snprintf(ident + ident_len, 1024, "%s=%.900s\n", ENV[i], v ? v : "");
  }
  int en = 0;
  for (int i = 0; i < argc; i++) {
    const char *a = argv[i];
    if (i > 0 && !strcmp(a, "-c")) continue;
    if (i > 0 && (!strcmp(a, "-o") || !strcmp(a, "-include-pch")) && i + 1 < argc) { i++; continue; }
    eargv[en++] = argv[i];
    ident_len += (size_t)sprintf(ident + ident_len, "%s\n", a);
  }
  eargv[en++] = "-E"; eargv[en] = 0;

  const char *dir = getenv("OBJ_CACHE_DIR");
  if (!dir || !*dir) dir = "build/obj-cache";

  /* The same C under the same headers: $TU_SLICE_FP is the caller's
   * fingerprint of every file the compile can read besides SRC (the
   * Makefile's RESULT_CACHE_FP). The key of the last compile of this text
   * is kept under it, so a run that changed nothing does not preprocess. */
  char same[65] = "", hex[65] = "";
  const char *fp = getenv("TU_SLICE_FP");
  if (fp && strlen(fp) >= 64) {
    FILE *f = fopen(src, "rb");
    size_t n = 0; char *body = f ? read_all(f, &n) : 0;
    if (f) fclose(f);
    if (body) {
      Sha h; sha_init(&h);
      sha_add(&h, "same 1\n", 7); sha_add(&h, ident, ident_len);
      sha_add(&h, fp, strlen(fp)); sha_add(&h, "\n", 1); sha_add(&h, body, n);
      sha_hex(&h, same); free(body);
      if (alias_read(dir, same, hex) && fetch(dir, hex, out)) { note("same"); return 0; }
    }
  }

  /* gcc at -O0 emits every static function of the headers, called or not,
   * so the kept declarations do not decide its object. clang at -O0 emits
   * the ones that are called. Such an object is kept under the text's own key. */
  int sliced = strcmp(opt, "-O0") || strstr(ccid, "clang");
  if (sliced) {
    size_t len; char *text = capture(eargv, &len);
    sliced = text && try_slice(text, len, ident, hex);
  }
  if (!sliced) {
    if (!*same) { note("uncached"); execvp(argv[0], argv); return 127; }
    memcpy(hex, same, 65);
  }
  if (fetch(dir, hex, out)) {
    if (*same) alias_write(dir, same, hex);
    note("hit"); return 0;
  }
  note("miss");
  int rc = run(argv, -1, -1);
  if (rc != 0) return rc;
  store(dir, hex, out);
  if (*same) alias_write(dir, same, hex);
  return 0;
}

static int prune_mode(int days) {
  const char *dir = getenv("OBJ_CACHE_DIR");
  if (!dir || !*dir) dir = "build/obj-cache";
  DIR *d = opendir(dir);
  if (!d) return 0;
  time_t limit = time(0) - (time_t)days * 86400;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.' && e->d_name[1] != 't') continue;
    char path[4096]; struct stat st;
    if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path) continue;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_mtime < limit) unlink(path);
  }
  closedir(d);
  return 0;
}

/* ---- the result cache's key (tools/result_cache.sh `lookup`, in one process) ----
 * A gate over an unchanged tree asks for one key per program and does nothing
 * else for most of them. As shell that is some twenty processes a program (the
 * scans below, a hasher per file, the lookup); here it is one. The rules are
 * result_cache.sh's, where they are explained, and the keys are the same
 * keys: `make result-key-test` compares the two on every program. */
static const char *const NC_WORDS[] = {
  "Time", "Process", "Benchmark", "Timeout", "Date", "DateTime", "clock_gettime", "sleep", "ENV", "Etc",
  "getenv", "isatty", "tty", "console", "winsize", "rand", "srand", "Random", "SecureRandom", "shuffle",
  "sample", "Thread", "Queue", "SizedQueue", "Mutex", "Monitor", "ConditionVariable", "Ractor", "fork",
  "spawn", "system", "exec", "popen", "Open3", "Signal", "trap", "wait_readable", "wait_writable",
  "io_wait", "scheduler", "File", "IO", "Dir", "FileUtils", "Pathname", "__dir__", "Tempfile", "Tmpdir",
  "ARGF", "DATA", "GC", "ObjectSpace", "WeakRef", "WeakMap", "define_finalizer", "Socket", "TCPServer",
  "TCPSocket", "UDPSocket", "UNIXSocket", "UNIXServer", "Addrinfo", "Net", "OpenSSL", "Resolv", 0 };
static int rc_word(int c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}
static int rc_space(int c) { return c == ' ' || (c >= 9 && c <= 13); }
static int rc_at(const char *p, int n, int i, const char *lit) {
  int k = (int)strlen(lit);
  return i + k <= n && !memcmp(p + i, lit, (size_t)k);
}
/* 1 when the line p[0..n) opts its program out of the cache. */
static int rc_nocache_line(const char *p, int n) {
  if (rc_at(p, n, 0, "# spinel: no-cache")) return 1;
  int i = 0;
  while (i < n && rc_space((unsigned char)p[i])) i++;
  if (i < n && p[i] == '#') return 0;
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)p[i];
    if (rc_word(c) && (i == 0 || !rc_word((unsigned char)p[i - 1]))) {
      int j = i;
      while (j < n && rc_word((unsigned char)p[j])) j++;
      if (in_list(NC_WORDS, p + i, j - i)) return 1;
    }
    if (c == '`' || rc_at(p, n, i, "$$") || rc_at(p, n, i, "%x") || rc_at(p, n, i, "_nonblock")) return 1;
    if ((rc_at(p, n, i, "load") || rc_at(p, n, i, "open")) && i + 4 < n && (p[i + 4] == ' ' || p[i + 4] == '(') &&
        (i == 0 || !(p[i - 1] == '.' || rc_word((unsigned char)p[i - 1])))) return 1;
  }
  return 0;
}
/* The `kind:path` of a require on the line, as a fresh string; else 0. */
static char *rc_require(const char *p, int n) {
  static const char *const KINDS[] = { "require_relative", "require", "load", 0 };
  int i = 0;
  while (i < n && rc_space((unsigned char)p[i])) i++;
  for (int k = 0; KINDS[k]; k++) {
    if (!rc_at(p, n, i, KINDS[k])) continue;
    int j = i + (int)strlen(KINDS[k]);
    while (j < n && (rc_space((unsigned char)p[j]) || p[j] == '(')) j++;
    if (j >= n || (p[j] != '"' && p[j] != '\'')) continue;
    int a = ++j;
    while (j < n && p[j] != '"' && p[j] != '\'') j++;
    if (j >= n || j == a) continue;
    char *r = malloc(strlen(KINDS[k]) + (size_t)(j - a) + 2);
    if (!r) die("out of memory");
    sprintf(r, "%s:%.*s", KINDS[k], j - a, p + a);
    return r;
  }
  return 0;
}
static int rc_is_file(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}
static char *rc_read(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (!f) return 0;
  char *b = read_all(f, len);
  fclose(f);
  return b;
}
/* 1 when SRC, or a local file it requires, however indirectly, opts out. A
 * path that resolves to no file here is a package's own code, in the C. */
static int rc_nocache(const char *src) {
  char *todo[512]; int ntodo = 0, done = 0, n = 0;
  todo[ntodo++] = strdup(src);
  while (done < ntodo) {
    const char *f = todo[done++];
    int seen = 0;
    for (int i = 0; i < done - 1 && !seen; i++) seen = !strcmp(todo[i], f);
    if (seen) continue;
    if (++n > 200) return 1;                 /* a require web this big: just run it */
    size_t len; char *text = rc_read(f, &len);
    if (!text) continue;
    const char *slash = strrchr(f, '/');
    int dirlen = slash ? (slash == f ? 1 : (int)(slash - f)) : 1;
    const char *dir = slash ? f : ".";
    for (size_t a = 0; a < len; ) {
      size_t b = a;
      while (b < len && text[b] != '\n') b++;
      if (rc_nocache_line(text + a, (int)(b - a))) return 1;
      char *req = rc_require(text + a, (int)(b - a));
      /* The shell this mirrors splits the list on blanks, so a path holding
       * one is looked up as its pieces: kept, for the keys to stay the same. */
      for (char *w = req ? strtok(req, " \t\n") : 0; w; w = strtok(0, " \t\n")) {
        const char *colon = strchr(w, ':'), *p = colon ? colon + 1 : w;
        /* a bare `require "x"` searches the load path (test/ in the corpus),
         * not the requiring file's directory */
        int bare = !strncmp(w, "require:", 8) && w[8] != '.';
        char *c = malloc((size_t)dirlen + strlen(p) + 8);
        if (!c) die("out of memory");
        for (int rb = 0; rb < 2; rb++) {
          if (bare) sprintf(c, "test/%s%s", p, rb ? ".rb" : "");
          else sprintf(c, "%.*s/%s%s", dirlen, dir, p, rb ? ".rb" : "");
          if (rc_is_file(c)) { if (ntodo < 512) todo[ntodo++] = strdup(c); break; }
        }
        free(c);
      }
      free(req);
      a = b + 1;
    }
    free(text);
  }
  return 0;
}
static int rc_file_hex(const char *path, char hex[65]) {
  size_t len; char *text = rc_read(path, &len);
  if (!text) return 0;
  Sha s; sha_init(&s); sha_add(&s, text, len); sha_hex(&s, hex);
  free(text);
  return 1;
}
/* key SRC CFILE IDENT [SIDECAR...]: 1 and the key, or 0 when not cached. */
static int rc_key(int argc, char **argv, char hex[65]) {
  const char *off = getenv("GATE_CACHE");
  if (argc < 3 || (off && !strcmp(off, "0"))) return 0;
  const char *src = argv[0], *cfile = argv[1], *ident = argv[2];
  if (!rc_is_file(src) || !rc_is_file(cfile)) return 0;
  /* IDENT starts with the fingerprint; one that failed to compute would key
   * every program on its C alone, so no key at all then */
  size_t fp = strcspn(ident, "|");
  if (fp != 64 || strspn(ident, "0123456789abcdef") < 64) return 0;
  if (rc_nocache(src)) return 0;
  Sha s; sha_init(&s); char h[65];
  sha_add(&s, "format 1\n", 9);
  sha_add(&s, ident, strlen(ident)); sha_add(&s, "\n", 1);
  for (int i = 0; i < 2; i++) {
    if (!rc_file_hex(argv[i ? 0 : 1], h)) return 0;
    sha_add(&s, h, 64); sha_add(&s, "\n", 1);
  }
  for (int i = 3; i < argc; i++) {
    if (rc_is_file(argv[i])) {
      /* a name the hashers print escaped has no one spelling: not cached */
      if (strpbrk(argv[i], "\\\n\r") || !rc_file_hex(argv[i], h)) return 0;
      sha_add(&s, h, 64); sha_add(&s, "  ", 2);
    } else sha_add(&s, "absent ", 7);
    sha_add(&s, argv[i], strlen(argv[i])); sha_add(&s, "\n", 1);
  }
  sha_hex(&s, hex);
  return 1;
}
static int rc_write_line(const char *path, const char *line, size_t len) {
  FILE *f = fopen(path, "wb");
  if (!f) return 0;
  int ok = fwrite(line, 1, len, f) == len && fputc('\n', f) != EOF;
  return fclose(f) == 0 && ok;
}
/* lookup KEY_OUT RESULT_OUT SRC CFILE IDENT [SIDECAR...]: 0 on a stored pass. */
static int rc_lookup(int argc, char **argv) {
  char hex[65], path[4096];
  if (argc < 5 || !rc_key(argc - 2, argv + 2, hex)) return 1;
  if (!rc_write_line(argv[0], hex, 64)) return 1;
  const char *dir = getenv("RESULT_CACHE_DIR");
  if (snprintf(path, sizeof path, "%s/%s", dir && *dir ? dir : "build/result-cache", hex) >= (int)sizeof path) return 1;
  size_t len; char *hit = rc_read(path, &len);
  if (!hit) return 1;
  utimes(path, 0);                           /* used: prune counts from here */
  if (len > 0 && hit[len - 1] == '\n') len--;
  if (memchr(hit, '\n', len) || len < 4 || memcmp(hit, "PASS", 4) || (len > 4 && (hit[4] != '\t' || len == 5))) return 1;
  return rc_write_line(argv[1], hit, len) ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc >= 3 && !strcmp(argv[1], "cc")) return cc_mode(argc - 2, argv + 2);
  if (argc >= 2 && !strcmp(argv[1], "prune")) return prune_mode(argc >= 3 ? atoi(argv[2]) : 14);
  if (argc >= 2 && !strcmp(argv[1], "result-lookup")) return rc_lookup(argc - 2, argv + 2);
  if (argc >= 2 && !strcmp(argv[1], "result-key")) {
    char hex[65];
    if (!rc_key(argc - 2, argv + 2, hex)) return 1;
    puts(hex);
    return 0;
  }
  const char *emit = 0, *ident = "";
  int ok = argc >= 2 && !strcmp(argv[1], "key");
  for (int i = 2; ok && i < argc; i++) {
    if (!strcmp(argv[i], "--emit") && i + 1 < argc) emit = argv[++i];
    else if (!strcmp(argv[i], "--ident") && i + 1 < argc) ident = argv[++i];
    else if (!strcmp(argv[i], "--counter-prefix") && i + 1 < argc && ncounter < 8) counter_prefix[ncounter++] = argv[++i];
    else if (!strcmp(argv[i], "--stats")) emit_stats = 1;
    else ok = 0;
  }
  if (!ok) {
    fprintf(stderr, "usage: tu_slice cc CC ARG... -c SRC.c -o OUT.o\n"
                    "       tu_slice key [--ident STR] [--counter-prefix P]... [--emit OUT.i] [--stats] < preprocessed.i\n"
                    "       tu_slice prune [DAYS]\n"
                    "       tu_slice result-key SRC CFILE IDENT [SIDECAR]...\n"
                    "       tu_slice result-lookup KEY_OUT RESULT_OUT SRC CFILE IDENT [SIDECAR]...\n");
    return 2;
  }
  size_t len; char *src = read_all(stdin, &len);
  char hex[65];
  slice(src, len, ident, emit, hex);
  printf("%s\n", hex);
  return 0;
}
