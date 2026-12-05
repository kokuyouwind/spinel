#!/bin/sh
# tu_slice_test.sh -- check tools/tu_slice.c, the key of the gate's object
# cache (`make tu-slice-test`).
#
#   tu_slice_test.sh TU_SLICE SPINEL JOBS CC FLAG... -- PROG.rb...
#
# The cache reuses an object when the kept declarations of its source are the
# same. That is right only if the kept declarations decide the object, so for
# each PROG this compiles the whole preprocessed C and the kept part of it
# with the same command and requires the two objects to be the same bytes.
# Before that, small C files pin the rules a corpus program may not exercise:
# what is always kept, what changes the key, and what leaves it alone.
set -u
slicer=$1; spinel=$2; jobs=$3; shift 3
cc=
while [ $# -gt 0 ] && [ "$1" != "--" ]; do cc="$cc $1"; shift; done
[ $# -gt 0 ] && shift
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tu-slice-test.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
bad() { echo "tu-slice-test: FAIL ($*)"; fail=1; }

# key HEADER-TEXT MAIN-TEXT [tu_slice arguments]: the key of main.c including h.h
key() {
  printf '%s\n' "$1" > "$tmp/h.h"; printf '#include "h.h"\n%s\n' "$2" > "$tmp/m.c"; shift 2
  $cc -I"$tmp" -E "$tmp/m.c" 2>/dev/null | "$slicer" key "$@" --emit "$tmp/kept.i" 2>/dev/null
}

used='static int used(int x) { return x + 1; }'
main='int main(void) { return used(1); }'
base=$(key "$used" "$main")
[ ${#base} -eq 64 ] || bad "no key for a plain program"

# A declaration the program does not reach is not in the key, wherever it is.
k=$(key "static int other(int x) { return x * 2; }
$used
struct unused_s { int a; };" "$main")
[ "$k" = "$base" ] || bad "an unreferenced function changed the key"
grep -q other "$tmp/kept.i" && bad "an unreferenced function was kept"

# A change to a function the program calls, or to one that function calls,
# or to a type it uses, changes the key.
k=$(key 'static int used(int x) { return x + 2; }' "$main")
[ "$k" != "$base" ] || bad "a changed callee kept the key"
deep='static int inner(int x) { return x; }
static int used(int x) { return inner(x) + 1; }'
k1=$(key "$deep" "$main")
k2=$(key "$(printf '%s' "$deep" | sed 's/return x;/return -x;/')" "$main")
[ "$k1" != "$k2" ] || bad "a changed callee of a callee kept the key"
ty='typedef struct { int a; } box_t;
static int used(int x) { box_t b = { x }; return b.a; }'
k1=$(key "$ty" "$main")
k2=$(key "$(printf '%s' "$ty" | sed 's/int a;/long a;/')" "$main")
[ "$k1" != "$k2" ] || bad "a changed type kept the key"
k1=$(key "enum { LIMIT = 3 };
static int used(int x) { return x + LIMIT; }" "$main")
k2=$(key "enum { LIMIT = 4 };
static int used(int x) { return x + LIMIT; }" "$main")
[ "$k1" != "$k2" ] || bad "a changed enumerator kept the key"

# What has an effect without being named is always kept.
for root in \
  '__attribute__((constructor)) static void at_start(void) { }' \
  'static void at_end(void) __attribute__((destructor)); static void at_end(void) { }' \
  'int exported_object = 3;' \
  'int exported_function(void) { return 3; }' \
  '#pragma pack(1)' \
  '__asm__(".globl tu_slice_marker");' \
  'static int kept_anyway __attribute__((used)) = 1;'; do
  k=$(key "$root
$used" "$main")
  [ -n "$k" ] && [ "$k" != "$base" ] || bad "not kept: $root"
done

# alias names its target in a string: the target is kept and is in the key.
al='static int target(void) { return 1; }
static int by_alias(void) __attribute__((alias("target")));
static int used(int x) { return x + by_alias(); }'
k1=$(key "$al" "$main")
k2=$(key "$(printf '%s' "$al" | sed 's/return 1;/return 2;/')" "$main")
[ -n "$k1" ] && [ "$k1" != "$k2" ] || bad "a changed alias target kept the key"

# clang at -O0 emits a function declared both with and without `inline`
# whether or not anything calls it, so it is in every key.
both='static inline int twice(int x) { return 2 * x; }
static int twice(int x);'
k1=$(key "$both
$used" "$main")
k2=$(key "$(printf '%s' "$both" | sed 's/2 \* x/3 * x/')
$used" "$main")
[ -n "$k1" ] && [ "$k1" != "$k2" ] || bad "a function declared with and without inline is not in the key"

# A name with several declarations keeps all of them: a later one may add an
# attribute that changes how the function is compiled.
k1=$(key "static int used(int x);
$used" "$main")
k2=$(key "__attribute__((noinline)) static int used(int x);
$used" "$main")
[ "$k1" != "$k2" ] || bad "a redeclaration with an attribute kept the key"

# __COUNTER__ names: the number shifts with every earlier use, the key does not.
ctr='#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define GUARD int CAT(_sp_gcr_, __COUNTER__) = 0
static int used(int x) { GUARD; GUARD; return x + 1; }'
k1=$(key "$ctr" "$main" --counter-prefix _sp_gcr_)
k2=$(key "$(printf '%s' "$ctr" | sed 's/^static int used/static int before(void) { GUARD; return 0; }\
static int used/')" "$main" --counter-prefix _sp_gcr_)
[ -n "$k1" ] && [ "$k1" = "$k2" ] || bad "a shifted __COUNTER__ name changed the key"
k=$(key "$ctr" "$main")
k3=$(key "$(printf '%s' "$ctr" | sed 's/^static int used/static int before(void) { GUARD; return 0; }\
static int used/')" "$main")
[ "$k" != "$k3" ] || bad "a renamed local kept the key without --counter-prefix"
# two guards swapped are two different programs
k4=$(key "$(printf '%s' "$ctr" | sed 's/GUARD; GUARD;/GUARD; GUARD; _sp_gcr_0 = _sp_gcr_1;/')" "$main" --counter-prefix _sp_gcr_)
k5=$(key "$(printf '%s' "$ctr" | sed 's/GUARD; GUARD;/GUARD; GUARD; _sp_gcr_1 = _sp_gcr_0;/')" "$main" --counter-prefix _sp_gcr_)
[ -n "$k4" ] && [ "$k4" != "$k5" ] || bad "two counter names were confused"
# a counter-style name that is not local to one item is refused
k=$(key 'static int _sp_gcr_7;
static int used(int x) { return x + _sp_gcr_7; }' "$main" --counter-prefix _sp_gcr_)
[ -z "$k" ] || bad "a top-level counter name was accepted"
k=$(key 'static int used(int x) { return x + _sp_gcr_7(); }' "$main" --counter-prefix _sp_gcr_)
[ -z "$k" ] || bad "a called counter name was accepted"

# An input that is not preprocessor output, or is cut short, has no key.
k=$(printf 'int main(void) { return 0; }\n' | "$slicer" key 2>/dev/null)
[ -z "$k" ] || bad "text without line markers got a key"
k=$(printf '# 1 "m.c"\nint main(void) { return 0;\n' | "$slicer" key 2>/dev/null)
[ -z "$k" ] || bad "an unterminated function got a key"

# The cc mode: a second compile is a copy of the first, and a changed source
# is compiled again.
export OBJ_CACHE_DIR="$tmp/cache" TU_SLICE_LOG="$tmp/log"
printf '%s\n' "$used" > "$tmp/h.h"; printf '#include "h.h"\n%s\n' "$main" > "$tmp/m.c"
"$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/a.o" || bad "cc mode: the compile failed"
if [ "$(cat "$tmp/log")" = uncached ]; then
  # gcc at -O0: the cc mode compiles every time, and the kept declarations
  # are not what its objects are made of
  echo "tu-slice-test: this compiler and -O level are not cached; the object comparisons are skipped"
  set --
else
  printf '%s\nstatic int later(void) { return 9; }\n' "$used" > "$tmp/h.h"
  "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/b.o" || bad "cc mode: the second compile failed"
  cmp -s "$tmp/a.o" "$tmp/b.o" || bad "cc mode: the reused object differs"
  printf 'static int used(int x) { return x + 5; }\n' > "$tmp/h.h"
  "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/c.o" || bad "cc mode: the third compile failed"
  cmp -s "$tmp/a.o" "$tmp/c.o" && bad "cc mode: a changed callee reused the object"
  [ "$(tr '\n' ' ' < "$tmp/log")" = "miss hit miss " ] || bad "cc mode: expected miss hit miss, got $(tr '\n' ' ' < "$tmp/log")"
  GATE_CACHE=0 "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/d.o" || bad "cc mode: GATE_CACHE=0 failed"
  [ "$(tail -1 "$tmp/log")" = uncached ] || bad "cc mode: GATE_CACHE=0 used the cache"
fi
# With the caller's fingerprint of the headers ($TU_SLICE_FP), the same text
# under the same fingerprint is a copy without preprocessing, at any -O level;
# under another fingerprint the kept declarations decide again.
fp1=$(printf '%064d' 1); fp2=$(printf '%064d' 2)
rm -rf "$tmp/cache"; : > "$tmp/log"
printf '%s\n' "$used" > "$tmp/h.h"
TU_SLICE_FP=$fp1 "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/e.o" || bad "cc mode: the compile under a fingerprint failed"
TU_SLICE_FP=$fp1 "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/f.o" || bad "cc mode: the second compile under a fingerprint failed"
cmp -s "$tmp/e.o" "$tmp/f.o" || bad "cc mode: the object reused under a fingerprint differs"
printf 'static int used(int x) { return x + 5; }\n' > "$tmp/h.h"
TU_SLICE_FP=$fp2 "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/g.o" || bad "cc mode: the compile under a new fingerprint failed"
cmp -s "$tmp/e.o" "$tmp/g.o" && bad "cc mode: a changed callee under a new fingerprint reused the object"
printf '%s\n' "$main" | sed 's/$/ /' > "$tmp/m2.c"; { printf '#include "h.h"\n'; cat "$tmp/m2.c"; } > "$tmp/m.c"
TU_SLICE_FP=$fp2 "$slicer" cc $cc -I"$tmp" -c "$tmp/m.c" -o "$tmp/i.o" || bad "cc mode: the compile of a changed text failed"
[ "$(tr '\n' ' ' < "$tmp/log")" = "miss same miss miss " ] || [ "$(tr '\n' ' ' < "$tmp/log")" = "miss same miss hit " ] ||
  bad "cc mode: expected miss same miss and a miss or hit, got $(tr '\n' ' ' < "$tmp/log")"
unset OBJ_CACHE_DIR TU_SLICE_LOG

# The corpus programs: the kept declarations compile to the same object.
one='
f=$1; bn=$(basename "$f" .rb); d="$TUS_TMP/p-$bn"; mkdir -p "$d/whole" "$d/kept"
"$TUS_SPINEL" "$f" -c --no-line-map -o "$d/t.c" >/dev/null 2>&1 || { echo "skip $f (spinel refused it)"; exit 0; }
$TUS_CC -E "$d/t.c" -o "$d/whole/t.i" 2>/dev/null || { echo "skip $f (not preprocessed)"; exit 0; }
"$TUS_SLICER" key --counter-prefix _sp_gcr_ --emit "$d/kept/t.i" < "$d/whole/t.i" >/dev/null 2>"$d/err" || { echo "FAIL $f (no key: $(cat "$d/err"))"; exit 0; }
(cd "$d/whole" && $TUS_CC_ABS -x cpp-output -c t.i -o t.o 2>/dev/null) || { echo "skip $f (not compiled)"; exit 0; }
(cd "$d/kept" && $TUS_CC_ABS -x cpp-output -c t.i -o t.o 2>"$d/err") || { echo "FAIL $f (the kept declarations do not compile: $(head -3 "$d/err"))"; exit 0; }
cmp -s "$d/whole/t.o" "$d/kept/t.o" && echo "same $f" || echo "FAIL $f (the kept declarations compile to another object)"
rm -rf "$d"
'
# preprocessed text includes nothing: clang rejects an unused -I under -Werror
cc_abs=$(printf '%s' "$cc" | sed 's| -I[^ ]*||g')
if [ $# -gt 0 ]; then
  printf '%s\n' "$@" | TUS_TMP="$tmp" TUS_SPINEL="$spinel" TUS_SLICER="$slicer" TUS_CC="$cc" TUS_CC_ABS="$cc_abs" \
    xargs -P "$jobs" -n 1 sh -c "$one" sh > "$tmp/progs"
  grep '^FAIL' "$tmp/progs" && fail=1
  same=$(grep -c '^same' "$tmp/progs"); skip=$(grep -c '^skip' "$tmp/progs")
  [ "$same" -gt 0 ] || bad "no corpus program was compared"
  echo "tu-slice-test: $same programs compile to the same object from their kept declarations, $skip skipped"
fi
[ $fail = 0 ] && echo "tu-slice-test: PASS" || exit 1
