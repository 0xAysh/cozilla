#!/bin/sh
# Reproducible curator mutation proof runner (POSIX sh).
#
# Usage:
#   sh crates/cz-coding/tests/curator_mutations/run.sh [row ...]
#
# With no arguments, runs every numbered row in the mutation proof table in
# crates/cz-coding/tests/curator_safety.rs. With arguments, runs only those
# row numbers (leading zeros allowed, e.g. `1 5 12` or `01 05 12`).
#
# Exits 0 only if the baseline tests pass and every selected row is RED
# (patch applied, code compiled, exactly one test ran, and that test failed
# by a panic in the test). Any other outcome is an error.

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/../../../.." && pwd -P)

# Canonicalize temporary base directory (handles symlinked /var -> /private/var on macOS).
tmp_base="${TMPDIR:-/tmp}"
if tmp_resolved=$(CDPATH= cd -P -- "$tmp_base" 2>/dev/null && pwd -P); then
    tmp_base="$tmp_resolved"
fi

workdir=$(mktemp -d "${tmp_base}/cz-curator-mutations.XXXXXX")
cleanup() {
    rm -rf -- "$workdir"
}
trap cleanup EXIT INT TERM

# Isolate Cargo build output, snapshots, and macOS SDKROOT.
export CARGO_TARGET_DIR="$workdir/target"
export INSTA_UPDATE=no
export GIT_CEILING_DIRECTORIES="$tmp_base"
unset SDKROOT || true

# Copy tracked workspace files into the isolated temp directory.
git -C "$repo_root" ls-files -z | tar -C "$repo_root" --null -T - -cf - | tar -C "$workdir" -xf -

table_file="$workdir/crates/cz-coding/tests/curator_safety.rs"
gf9_file="$workdir/crates/cz-coding/tests/golden_fixture_9.rs"
rows_file="$workdir/rows.tsv"

# Parse numbered mutation table rows:
# //! | 01 | `test_name` | `file::fn` | description |
awk -F'|' '
    /^\/\/! \| [0-9][0-9]+ \|/ {
        num = $2; test = $3; guard = $4
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", num)
        gsub(/^[[:space:]`]+|[[:space:]`]+$/, "", test)
        gsub(/^[[:space:]`]+|[[:space:]`]+$/, "", guard)
        printf "%s\t%s\t%s\n", num, test, guard
    }
' "$table_file" > "$rows_file"

total_table_rows=$(wc -l < "$rows_file" | tr -d '[:space:]')
if [ "$total_table_rows" -eq 0 ]; then
    echo "ERROR: no numbered rows found in $table_file" >&2
    exit 1
fi

# Validate selected row arguments (if any).
selected_file="$workdir/selected.tsv"
if [ "$#" -eq 0 ]; then
    cp "$rows_file" "$selected_file"
    # Verify one-to-one mapping between table rows and patch files on full runs.
    patch_count=$(find "$script_dir" -maxdepth 1 -name '*.patch' -type f | wc -l | tr -d '[:space:]')
    if [ "$patch_count" -ne "$total_table_rows" ]; then
        echo "ERROR: patch count ($patch_count) != table row count ($total_table_rows)" >&2
        exit 1
    fi
else
    : > "$selected_file"
    for arg in "$@"; do
        case "$arg" in
            ''|*[!0-9]*)
                echo "ERROR: invalid row number '$arg'" >&2
                exit 1
                ;;
        esac
        # Normalize integer value for matching (strips leading zeros; POSIX-safe for 0).
        arg_num=$(awk -v a="$arg" 'BEGIN { print a + 0 }')
        match=$(awk -F'\t' -v want="$arg_num" '($1 + 0) == want { print }' "$rows_file")
        if [ -z "$match" ]; then
            echo "ERROR: row number '$arg' not found in mutation table" >&2
            exit 1
        fi
        printf '%s\n' "$match" >> "$selected_file"
    done
fi

# Print header metadata for reproducibility logs.
if [ "$#" -eq 0 ]; then
    run_cmd="sh crates/cz-coding/tests/curator_mutations/run.sh"
else
    run_cmd="sh crates/cz-coding/tests/curator_mutations/run.sh $*"
fi
core_tree=$(git -C "$repo_root" rev-parse HEAD:crates/cz-core/src)
coding_tree=$(git -C "$repo_root" rev-parse HEAD:crates/cz-coding/src)
rustc_ver=$(rustc --version)
run_date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "Command: $run_cmd"
echo "Date: $run_date"
echo "Rustc: $rustc_ver"
echo "Tree crates/cz-core/src: $core_tree"
echo "Tree crates/cz-coding/src: $coding_tree"

# Baseline: run both test targets unmutated and require green.
baseline_log="$workdir/baseline.log"
echo "Baseline: cargo test -p cz-coding --test curator_safety --test golden_fixture_9 --locked"
if ! (cd "$workdir" && cargo test -p cz-coding --test curator_safety --test golden_fixture_9 --locked) >"$baseline_log" 2>&1; then
    echo "ERROR: unmutated baseline tests failed" >&2
    cat "$baseline_log" >&2
    exit 1
fi
echo "Baseline: PASS"

red_count=0
err_count=0
total_selected=0

find_patch() {
    row_num="$1"
    # Match exact zero-padded prefix `<NN>-*.patch` or `<NN>.patch`.
    matches_file="$workdir/patch_matches.txt"
    : > "$matches_file"
    for p in "$script_dir/${row_num}-"*.patch "$script_dir/${row_num}.patch"; do
        if [ -f "$p" ]; then
            printf '%s\n' "$p" >> "$matches_file"
        fi
    done
    count=$(wc -l < "$matches_file" | tr -d '[:space:]')
    if [ "$count" -ne 1 ]; then
        return 1
    fi
    cat "$matches_file"
}

find_test_bin() {
    tname="$1"
    if grep -q "^fn ${tname}(" "$curator_src"; then
        echo "curator_safety"
    elif grep -q "^fn ${tname}(" "$gf9_file"; then
        echo "golden_fixture_9"
    else
        echo "unknown"
    fi
}

curator_src="$table_file"
test_log="$workdir/row.log"
apply_log="$workdir/apply.log"

while IFS='	' read -r num test_name guard; do
    total_selected=$((total_selected + 1))

    if ! patch_path=$(find_patch "$num"); then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: missing or ambiguous patch file | - | -"
        continue
    fi

    # Reject empty or hunkless patches explicitly (git apply exits 0 on empty input).
    if [ ! -s "$patch_path" ] || ! grep -q '^@@ ' "$patch_path"; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: empty patch (no hunks) | - | -"
        continue
    fi

    test_bin=$(find_test_bin "$test_name")
    if [ "$test_bin" = "unknown" ]; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: test '$test_name' not found in curator_safety or golden_fixture_9 | - | -"
        continue
    fi

    if ! (cd "$workdir" && git apply --whitespace=nowarn "$patch_path") >"$apply_log" 2>&1; then
        err_count=$((err_count + 1))
        reason=$(head -n 1 "$apply_log" | tr '\r\n|' '   ')
        echo "$num | $test_name | $guard | ERROR: patch did not apply ($reason) | - | -"
        continue
    fi

    test_status=0
    (cd "$workdir" && cargo test -p cz-coding --test "$test_bin" --locked -- "$test_name" --exact) >"$test_log" 2>&1 || test_status=$?

    if ! (cd "$workdir" && git apply -R --whitespace=nowarn "$patch_path") >"$apply_log" 2>&1; then
        err_count=$((err_count + 1))
        reason=$(head -n 1 "$apply_log" | tr '\r\n|' '   ')
        echo "$num | $test_name | $guard | ERROR: failed to revert patch ($reason) | - | -"
        echo "Summary: $red_count/$total_selected RED, $err_count error(s)"
        exit 1
    fi

    # Classify strictly: RED requires compile success, exactly 1 test run,
    # non-zero exit, FAILED test line, and a panic line with location.
    running_line=$(grep -E '^running [0-9]+ tests?$' "$test_log" | head -n 1 || true)
    if [ -z "$running_line" ]; then
        err_count=$((err_count + 1))
        if grep -qE '^error(\[E[0-9]+\])?:' "$test_log"; then
            detail=$(grep -E '^error(\[E[0-9]+\])?:' "$test_log" | head -n 1 | tr '\r\n|' '   ')
            echo "$num | $test_name | $guard | ERROR: compile failed ($detail) | - | -"
        else
            echo "$num | $test_name | $guard | ERROR: test binary did not run | - | -"
        fi
        continue
    fi

    run_count=$(printf '%s\n' "$running_line" | awk '{print $2}')
    if [ "$run_count" -ne 1 ]; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: ran $run_count tests (expected 1) | - | -"
        continue
    fi

    if [ "$test_status" -eq 0 ]; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: test passed (expected panic) | - | -"
        continue
    fi

    if ! grep -qF "test ${test_name} ... FAILED" "$test_log"; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: test exited non-zero without FAILED status | - | -"
        continue
    fi

    panic_info=$(awk '
        /panicked at / && !found {
            line = $0
            sub(/^.*panicked at /, "", line)
            sub(/:$/, "", line)
            loc = line
            found = 1
            next
        }
        found {
            msg = $0
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", msg)
            if (msg != "") {
                gsub(/\|/, "/", msg)
                printf "%s\t%s\n", loc, msg
                exit
            }
        }
        END {
            if (found && msg == "") {
                printf "%s\t%s\n", loc, "(no message)"
            }
        }
    ' "$test_log")

    if [ -z "$panic_info" ]; then
        err_count=$((err_count + 1))
        echo "$num | $test_name | $guard | ERROR: test failed without a panic | - | -"
        continue
    fi

    panic_loc=$(printf '%s' "$panic_info" | cut -f1)
    panic_msg=$(printf '%s' "$panic_info" | cut -f2-)
    red_count=$((red_count + 1))
    echo "$num | $test_name | $guard | RED | $panic_loc | $panic_msg"
done < "$selected_file"

echo "Summary: $red_count/$total_selected RED, $err_count error(s)"
if [ "$err_count" -ne 0 ] || [ "$red_count" -ne "$total_selected" ] || [ "$total_selected" -eq 0 ]; then
    exit 1
fi
exit 0
