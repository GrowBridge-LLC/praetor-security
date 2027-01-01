#!/usr/bin/env bash
# Decide whether a change may land. PRAETOR never starts git; this script does.
# Any failure is exit 2. An attacker writes every file, name and attribute of the change.

set -uo pipefail

die() {
  printf '%s\n' "only-new: $*" >&2
  exit 2
}

if [ "$#" -ne 3 ]; then
  die "need MAIN_COMMIT HEAD_COMMIT OUT_DIR"
fi

MAIN_COMMIT=$1
HEAD_COMMIT=$2
OUT_DIR=$3

case "$OUT_DIR" in
  -*) OUT_DIR="./$OUT_DIR" ;;
esac

is_full_hash() {
  case "$1" in
    *[!0123456789abcdefABCDEF]*) return 1 ;;
  esac
  [ "${#1}" -eq 40 ] || [ "${#1}" -eq 64 ]
}

if ! is_full_hash "$MAIN_COMMIT" || ! is_full_hash "$HEAD_COMMIT"; then
  die "both commits must be full hashes"
fi

git_ver=$(git --version) || die "git is required"
git_ver=${git_ver#git version }
git_maj=${git_ver%%.*}
git_rest=${git_ver#*.}
git_min=${git_rest%%.*}
case "$git_maj" in
  ''|*[!0123456789]*) die "git 2.41 or later is required" ;;
esac
case "$git_min" in
  ''|*[!0123456789]*) die "git 2.41 or later is required" ;;
esac
if [ "$git_maj" -lt 2 ] || { [ "$git_maj" -eq 2 ] && [ "$git_min" -lt 41 ]; }; then
  die "git 2.41 or later is required"
fi

if ! command -v timeout >/dev/null || ! command -v sort >/dev/null || ! command -v comm >/dev/null; then
  die "GNU tools are required"
fi

export LC_ALL=C

# A hook sets GIT_DIR; these three answers must still come from the project.
OBJDIR=$(git rev-parse --path-format=absolute --git-path objects) || die "not a git project"
[ -n "$OBJDIR" ] || die "not a git project"
OBJFMT=$(git rev-parse --show-object-format) || die "git failed: object format"
case "$OBJFMT" in
  sha1|sha256) ;;
  *) die "git failed: object format" ;;
esac
shallow=$(git rev-parse --is-shallow-repository) || die "git failed: shallow"
if [ "$shallow" = true ]; then
  die "shallow project"
fi

# Later git must not read the project config, attributes, or replace refs.
for _gitvar in $(compgen -e); do
  case $_gitvar in
    GIT_*) unset "$_gitvar" ;;
  esac
done
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_ATTR_NOSYSTEM=1
export GIT_NO_REPLACE_OBJECTS=1
export GIT_TERMINAL_PROMPT=0
# $HOME/.config/git/attributes still applies in a new folder.
# A written commit-graph can name false parents, so later git must ignore it.
GIT_CFG=(-c core.attributesFile=/dev/null -c core.commitGraph=false -c core.multiPackIndex=false -c pack.useBitmaps=false)

# GIT_INDEX_FILE is set after the work folder exists.
g() {
  local step=$1
  shift
  git "${GIT_CFG[@]}" "$@"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "only-new: git failed: $step" >&2
    exit 2
  fi
}

g_out() {
  local step=$1
  local dest=$2
  shift 2
  git "${GIT_CFG[@]}" "$@" >"$dest"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "only-new: git failed: $step" >&2
    exit 2
  fi
}

if [ -e "$OUT_DIR" ]; then
  [ -d "$OUT_DIR" ] || die "OUT_DIR is not a folder"
  leftover=$(ls -A -- "$OUT_DIR") || die "cannot read OUT_DIR"
  [ -z "$leftover" ] || die "OUT_DIR is not empty"
else
  mkdir -p -- "$OUT_DIR" || die "cannot create OUT_DIR"
fi

TMP_ROOT=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
T=$(mktemp -d "$TMP_ROOT/only-new.XXXXXX") || die "cannot create work folder"
# Relative TMPDIR would leave a path that later git calls resolve against cwd.
T=$(CDPATH= cd -P -- "$T" && pwd) || die "cannot resolve work folder"
CHILD=

stop_child() {
  if [ -n "${CHILD:-}" ]; then
    kill -TERM "$CHILD" 2>/dev/null || true
    wait "$CHILD" 2>/dev/null || true
    CHILD=
  fi
}

cleanup() {
  stop_child
  rm -rf -- "$T"
}

on_signal() {
  trap - TERM INT
  stop_child
  rm -rf -- "$T"
  trap - EXIT
  exit 2
}

trap cleanup EXIT
trap on_signal TERM INT

# Alternates is one path per line; a quote or hash would change the meaning.
case "$OBJDIR" in
  *$'\n'*|\"*|\#*) die "object folder path is not usable" ;;
esac

git "${GIT_CFG[@]}" init -q --bare --template= --object-format="$OBJFMT" "$T/git" \
  || die "cannot create git folder"
mkdir -p -- "$T/git/objects/info" "$T/work" || die "cannot create git folder"
printf '%s\n' "$OBJDIR" >"$T/git/objects/info/alternates" \
  || die "cannot write alternates"

export GIT_DIR="$T/git"
export GIT_WORK_TREE="$T/work"
export GIT_INDEX_FILE="$T/index"

kind_main=$(git "${GIT_CFG[@]}" cat-file -t "$MAIN_COMMIT") || die "unknown MAIN_COMMIT"
kind_head=$(git "${GIT_CFG[@]}" cat-file -t "$HEAD_COMMIT") || die "unknown HEAD_COMMIT"
[ "$kind_main" = commit ] || die "MAIN_COMMIT is not a commit"
[ "$kind_head" = commit ] || die "HEAD_COMMIT is not a commit"

g_out "empty tree" "$T/empty" hash-object -t tree /dev/null -w
EMPTY=$(cat "$T/empty") || die "cannot read empty tree hash"
[ -n "$EMPTY" ] || die "empty tree hash is empty"

g_out "merge-base" "$T/basehash" merge-base "$MAIN_COMMIT" "$HEAD_COMMIT"
BASE_COMMIT=$(cat "$T/basehash") || die "cannot read merge-base"
[ -n "$BASE_COMMIT" ] || die "merge-base is empty"

export_full() {
  local sha=$1
  local dest=$2
  local step=$3
  rm -f -- "$GIT_INDEX_FILE"
  g "read-tree $step" read-tree "$sha"
  mkdir -p "$dest" || die "cannot create $step folder"
  g "export $step" --attr-source="$EMPTY" checkout-index -a --prefix="$dest/"
}

# Names of submodules and links: print only, never change the exit code.
g_out "diff modes" "$T/modes" diff-tree -r --ignore-submodules=none --no-renames --no-commit-id -z "$BASE_COMMIT" "$HEAD_COMMIT"
if [ -s "$T/modes" ]; then
  while IFS= read -r -d '' meta && IFS= read -r -d '' path; do
    newmode=${meta#* }
    newmode=${newmode%% *}
    quoted=$(printf '%q' "$path")
    if [ "$newmode" = 160000 ]; then
      printf 'only-new: submodule not read: %s\n' "$quoted"
    elif [ "$newmode" = 120000 ]; then
      printf 'only-new: link not read: %s\n' "$quoted"
    fi
  done <"$T/modes"
fi

PRAETOR_START=$SECONDS
PRAETOR_LIMIT=1800

run_praetor() {
  local outfolder=$1
  shift
  local left=$((PRAETOR_LIMIT - (SECONDS - PRAETOR_START)))
  if [ "$left" -le 0 ]; then
    printf '%s\n' "only-new: PRAETOR time limit reached" >&2
    return 2
  fi
  # PRAETOR never starts git; the three git paths stay in this shell only.
  env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE \
    timeout --signal=TERM --kill-after=30 "$left" praetor "$@" >/dev/null &
  CHILD=$!
  wait "$CHILD"
  local rc=$?
  CHILD=
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; then
    printf '%s\n' "only-new: PRAETOR time limit reached" >&2
    return 2
  fi
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ]; then
    if [ ! -s "$outfolder/praetor-report.json" ]; then
      printf '%s\n' "PRAETOR wrote no report" >&2
      return 2
    fi
  fi
  return "$rc"
}

ok_code() {
  [ "$1" -eq 0 ] || [ "$1" -eq 1 ] || [ "$1" -eq 3 ]
}

combine() {
  local a=$1
  local b=$2
  if ! ok_code "$a" || ! ok_code "$b"; then
    printf '2'
    return
  fi
  if [ "$a" -eq 1 ] || [ "$b" -eq 1 ]; then
    printf '1'
    return
  fi
  if [ "$a" -eq 3 ] || [ "$b" -eq 3 ]; then
    printf '3'
    return
  fi
  printf '0'
}

clean_prog() {
  # Program text must not start a new line or carry a control character.
  printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037\177'
}

PRAETOR_BIN=$(command -v praetor) || die "praetor is not on PATH"
[ -n "$PRAETOR_BIN" ] || die "praetor is not on PATH"
PRAETOR_REAL=$(readlink -f -- "$PRAETOR_BIN") || die "cannot resolve praetor"
[ -n "$PRAETOR_REAL" ] || die "cannot resolve praetor"
PRAETOR_REAL=$(clean_prog "$PRAETOR_REAL")
case "$PRAETOR_REAL" in
  *$'\n'*|*$'\r'*) die "praetor path is not usable" ;;
esac

VER_RAW=$(praetor --version) || die "praetor --version failed"
VER_RAW=$(clean_prog "$VER_RAW")
VER_LINE=${VER_RAW%%$'\n'*}
VER_LINE=${VER_LINE%"${VER_LINE##*[![:space:]]}"}
case "$VER_LINE" in
  praetor\ *) PRAETOR_VERSION=${VER_LINE#praetor } ;;
  *) PRAETOR_VERSION=$VER_LINE ;;
esac
[ -n "$PRAETOR_VERSION" ] || die "praetor --version gave no version"
case "$PRAETOR_VERSION" in
  *[!A-Za-z0-9._+-]*) die "praetor --version gave no version" ;;
esac

if [ "${PRAETOR_EXPECT_VERSION+x}" = x ]; then
  if [ -z "$PRAETOR_EXPECT_VERSION" ]; then
    die "PRAETOR_EXPECT_VERSION is set but empty"
  fi
  if [ "$PRAETOR_VERSION" != "$PRAETOR_EXPECT_VERSION" ]; then
    die "praetor version is $PRAETOR_VERSION, expected $PRAETOR_EXPECT_VERSION"
  fi
fi

printf 'only-new: praetor %s at %s\n' "$PRAETOR_VERSION" "$PRAETOR_REAL"

# --- tree check ---
export_full "$HEAD_COMMIT" "$T/head" head
export_full "$BASE_COMMIT" "$T/base" base
if [ "$BASE_COMMIT" = "$MAIN_COMMIT" ]; then
  # Merge base is the tip of main: both older folders would be the same tree.
  run_praetor "$OUT_DIR/tree" "$T/head" --new-since "$T/base" \
    --engines all --no-registry --fail-on HIGH --max-file-size 20000000 \
    --format both --out "$OUT_DIR/tree"
else
  export_full "$MAIN_COMMIT" "$T/tip" tip
  run_praetor "$OUT_DIR/tree" "$T/head" --new-since "$T/base" --new-since "$T/tip" \
    --engines all --no-registry --fail-on HIGH --max-file-size 20000000 \
    --format both --out "$OUT_DIR/tree"
fi
TREE_CODE=$?

write_placeholder() {
  local folder=$1
  mkdir -p "$folder" || die "cannot create range folder"
  printf '%s\n' 'only-new placeholder' >"$folder/only-new-placeholder.txt" \
    || die "cannot write placeholder"
}

exist_paths() {
  local tree=$1
  local changed=$2
  local dest=$3
  local step=$4
  g_out "ls-tree $step" "$T/lstree" ls-tree -r --full-tree --name-only -z "$tree"
  sort -z "$T/lstree" >"$T/lstree.sorted"
  local rc=$?
  [ "$rc" -eq 0 ] || die "sort failed: $step"
  if [ -s "$T/lstree" ] && [ ! -s "$T/lstree.sorted" ]; then
    die "sort failed: $step"
  fi
  sort -z "$changed" >"$T/changed.sorted"
  rc=$?
  [ "$rc" -eq 0 ] || die "sort failed: changed $step"
  if [ -s "$changed" ] && [ ! -s "$T/changed.sorted" ]; then
    die "sort failed: changed $step"
  fi
  comm -z -12 "$T/changed.sorted" "$T/lstree.sorted" >"$dest"
  rc=$?
  [ "$rc" -eq 0 ] || die "comm failed: $step"
}

export_paths() {
  local sha=$1
  local list=$2
  local dest=$3
  local step=$4
  mkdir -p "$dest" || die "cannot create $step"
  if [ ! -s "$list" ]; then
    return 0
  fi
  rm -f -- "$GIT_INDEX_FILE"
  g "read-tree $step" read-tree "$sha"
  g "export $step" --attr-source="$EMPTY" checkout-index --prefix="$dest/" --stdin -z <"$list"
}

# --- range check ---
RANGE_CODE=0
r1=0
r2=0
run1=0
run2=0
g_out "rev-list" "$T/revlist" rev-list --parents "$MAIN_COMMIT".."$HEAD_COMMIT"
# An empty list is right only when HEAD is main or an ancestor of main.
if [ ! -s "$T/revlist" ] && [ "$BASE_COMMIT" != "$HEAD_COMMIT" ]; then
  die "rev-list is empty"
fi
ncommits=0
if [ -s "$T/revlist" ]; then
  ncommits=$(wc -l <"$T/revlist") || die "cannot count commits"
  ncommits=${ncommits// /}
fi
case "$ncommits" in
  ''|*[!0123456789]*) die "cannot count commits" ;;
esac

if [ "$ncommits" -gt 200 ]; then
  printf '%s\n' "only-new: squash or split the change" >&2
  RANGE_CODE=2
else
  mkdir -p "$T/1/h" "$T/1/m" "$T/1/b1" "$T/2/h" "$T/2/m" "$T/2/b1" "$T/2/b2" \
    || die "cannot create range folders"
  write_placeholder "$T/1/h"
  write_placeholder "$T/1/m"
  write_placeholder "$T/1/b1"
  write_placeholder "$T/2/h"
  write_placeholder "$T/2/m"
  write_placeholder "$T/2/b1"
  write_placeholder "$T/2/b2"

  range_fail=0

  if [ "$ncommits" -gt 0 ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      set -- $line
      sha=$1
      shift
      nparents=$#
      if [ "$nparents" -gt 2 ]; then
        printf '%s\n' "only-new: merge with more than two parents" >&2
        range_fail=2
        break
      fi
      if [ "$nparents" -le 1 ]; then
        run=1
        run1=1
      else
        run=2
        run2=1
      fi
      g_out "diff-tree $sha" "$T/changed" diff-tree -r -c --root --no-renames --no-commit-id --name-only -z "$sha"
      exist_paths "$sha" "$T/changed" "$T/exist.h" "h $sha"
      export_paths "$sha" "$T/exist.h" "$T/$run/h/$sha" "h $sha"
      exist_paths "$MAIN_COMMIT" "$T/changed" "$T/exist.m" "m $sha"
      export_paths "$MAIN_COMMIT" "$T/exist.m" "$T/$run/m/$sha" "m $sha"
      if [ "$nparents" -ge 1 ]; then
        p1=$1
        exist_paths "$p1" "$T/changed" "$T/exist.b1" "b1 $sha"
        export_paths "$p1" "$T/exist.b1" "$T/$run/b1/$sha" "b1 $sha"
      else
        mkdir -p "$T/$run/b1/$sha" || die "cannot create b1 folder"
      fi
      if [ "$run" -eq 2 ]; then
        p2=$2
        exist_paths "$p2" "$T/changed" "$T/exist.b2" "b2 $sha"
        export_paths "$p2" "$T/exist.b2" "$T/$run/b2/$sha" "b2 $sha"
      fi
    done <"$T/revlist"
  fi

  if [ "$range_fail" -eq 2 ]; then
    RANGE_CODE=2
  else
    if [ "$run1" -eq 1 ]; then
      run_praetor "$OUT_DIR/range-1" "$T/1/h" --new-since "$T/1/m" --new-since "$T/1/b1" \
        --engines secrets --no-registry --fail-on HIGH --max-file-size 20000000 \
        --format both --out "$OUT_DIR/range-1"
      r1=$?
    fi
    if [ "$run2" -eq 1 ]; then
      run_praetor "$OUT_DIR/range-2" "$T/2/h" --new-since "$T/2/m" --new-since "$T/2/b1" --new-since "$T/2/b2" \
        --engines secrets --no-registry --fail-on HIGH --max-file-size 20000000 \
        --format both --out "$OUT_DIR/range-2"
      r2=$?
    fi
    if [ "$run1" -eq 0 ] && [ "$run2" -eq 0 ]; then
      RANGE_CODE=0
    elif [ "$run1" -eq 1 ] && [ "$run2" -eq 0 ]; then
      RANGE_CODE=$r1
    elif [ "$run1" -eq 0 ] && [ "$run2" -eq 1 ]; then
      RANGE_CODE=$r2
    else
      RANGE_CODE=$(combine "$r1" "$r2")
    fi
  fi
fi

RESULT=$(combine "$TREE_CODE" "$RANGE_CODE")

print_text_report() {
  local file=$1
  if [ -f "$file" ]; then
    cat -- "$file"
  fi
}

if [ "$RESULT" != 0 ]; then
  if [ "$TREE_CODE" -ne 0 ]; then
    print_text_report "$OUT_DIR/tree/praetor-report.txt"
  fi
  if [ "$r1" -ne 0 ]; then
    print_text_report "$OUT_DIR/range-1/praetor-report.txt"
  fi
  if [ "$r2" -ne 0 ]; then
    print_text_report "$OUT_DIR/range-2/praetor-report.txt"
  fi
fi

if [ "$RESULT" = 1 ] && [ "$RANGE_CODE" -eq 1 ]; then
  printf '%s\n' "only-new: a real secret must be replaced at its provider; a new branch with one clean commit is the way out"
fi

# The tree report is printed already when TREE_CODE is not 0.
tree_report="$OUT_DIR/tree/praetor-report.txt"
if [ "$TREE_CODE" -eq 0 ] && [ -f "$tree_report" ] && [ -r "$tree_report" ]; then
  named_line=
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      *"named, not checked:"*)
        named_line="named, not checked:${line#*named, not checked:}"
        break
        ;;
    esac
  done <"$tree_report"
  if [ -n "$named_line" ]; then
    named_line=$(printf '%s' "$named_line" | tr -d '\000-\037\177')
    named_line="only-new: $named_line"
    printf '%s\n' "${named_line:0:2000}"
  fi
fi

printf 'only-new: tree %s, range %s, result %s\n' "$TREE_CODE" "$RANGE_CODE" "$RESULT"
exit "$RESULT"
