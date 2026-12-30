#!/bin/sh
# Read cargo-llvm-cov JSON (--json --summary-only) and write a markdown
# coverage table. With a second JSON file, compare head vs base and exit 1
# when workspace line coverage falls, using two decimal places.
#
# Usage:
#   coverage-report.sh HEAD.json [BASE.json] [OUT.md]
#
# Default exclusions from cargo-llvm-cov stay in force (tests/, examples/,
# benches/, target/, registry). No extra crate or binary exclusions.
# Per-crate rows come from `cargo metadata --no-deps` workspace members.

set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 HEAD.json [BASE.json] [OUT.md]" >&2
    exit 2
fi

HEAD_JSON=$1
BASE_JSON=
OUT_MD=

if [ "$#" -ge 2 ]; then
    case $2 in
        *.json)
            BASE_JSON=$2
            if [ "$#" -eq 3 ]; then
                OUT_MD=$3
            fi
            ;;
        *)
            OUT_MD=$2
            ;;
    esac
fi

if [ ! -f "$HEAD_JSON" ]; then
    echo "coverage-report: missing head JSON: $HEAD_JSON" >&2
    exit 2
fi
if [ -n "$BASE_JSON" ] && [ ! -f "$BASE_JSON" ]; then
    echo "coverage-report: missing base JSON: $BASE_JSON" >&2
    exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "coverage-report: jq is required" >&2
    exit 2
fi
if ! command -v cargo >/dev/null 2>&1; then
    echo "coverage-report: cargo is required" >&2
    exit 2
fi

# Round a percentage to two decimal places (half away from zero via awk).
round2() {
    awk -v n="$1" 'BEGIN { printf "%.2f", n + 0 }'
}

delta2() {
    awk -v h="$1" -v b="$2" 'BEGIN { printf "%+.2f", (h + 0) - (b + 0) }'
}

# Extract workspace totals: lines regions functions as "pct covered count"
totals() {
    jq -r '
      .data[0].totals as $t
      | [
          $t.lines.percent, $t.lines.covered, $t.lines.count,
          $t.regions.percent, $t.regions.covered, $t.regions.count,
          $t.functions.percent, $t.functions.covered, $t.functions.count
        ]
      | @tsv
    ' "$1"
}

# Workspace members as "name<TAB>relative-dir". Relative paths let a base
# coverage JSON from another worktree still map onto the same crates.
workspace_members() {
    cargo metadata --no-deps --format-version 1 | jq -r '
      .workspace_root as $root
      | .packages[]
      | (.manifest_path | sub("/Cargo.toml$"; "") | sub("^" + $root + "/"; "")) as $rel
      | [.name, $rel]
      | @tsv
    '
}

MEMBERS_RAW=$(workspace_members)
if [ -z "$MEMBERS_RAW" ]; then
    echo "coverage-report: cargo metadata listed no workspace members" >&2
    exit 2
fi

# Table order follows cargo metadata. Matching uses longest relative dir first
# so bins/octorsvpn does not steal bins/octorsvpn-peer.
CRATES=$(printf "%s\n" "$MEMBERS_RAW" | awk -F '\t' 'NF { print $1 }')
MEMBERS=$(printf "%s\n" "$MEMBERS_RAW" | awk -F '\t' '{ print length($2) "\t" $0 }' | sort -nr | cut -f2-)

# Per-crate line counts. Maps source paths onto discovered workspace members.
# Output: crate<TAB>covered<TAB>count
crate_lines() {
    json=$1
    jq -r '.data[0].files[]? | [.filename, .summary.lines.covered, .summary.lines.count] | @tsv' "$json" \
      | awk -F '\t' -v members="$MEMBERS" '
          BEGIN {
            n = split(members, rows, "\n")
            for (i = 1; i <= n; i++) {
              if (rows[i] == "") continue
              split(rows[i], parts, "\t")
              names[i] = parts[1]
              dirs[i] = parts[2]
            }
          }
          {
            path = $1
            covered[path] = $2
            count[path] = $3
            crate = ""
            for (i = 1; i <= n; i++) {
              dir = dirs[i]
              if (dir == "") continue
              prefix = "/" dir "/"
              if (path == dir || index(path, prefix) != 0) {
                crate = names[i]
                break
              }
              if (index(path, dir "/") == 1) {
                crate = names[i]
                break
              }
            }
            if (crate == "") next
            crate_covered[crate] += $2
            crate_count[crate] += $3
          }
          END {
            for (crate in crate_count) {
              print crate "\t" crate_covered[crate] "\t" crate_count[crate]
            }
          }
        '
}

pct_of() {
    covered=$1
    count=$2
    if [ "$count" -eq 0 ]; then
        printf "0.00"
    else
        awk -v c="$covered" -v n="$count" 'BEGIN { printf "%.2f", (c * 100.0) / n }'
    fi
}

lookup_crate() {
    # $1 = crate name, remaining lines on stdin from crate_lines
    awk -F '\t' -v c="$1" '$1 == c { print $2 "\t" $3; found=1 } END { if (!found) print "0\t0" }'
}

HEAD_TOTALS=$(totals "$HEAD_JSON")
# shellcheck disable=SC2086
set -- $HEAD_TOTALS
HEAD_LINE=$(round2 "$1")
HEAD_REGION=$(round2 "$4")
HEAD_FUNC=$(round2 "$7")
HEAD_CRATES=$(crate_lines "$HEAD_JSON")

if [ -n "$BASE_JSON" ]; then
    BASE_TOTALS=$(totals "$BASE_JSON")
    # shellcheck disable=SC2086
    set -- $BASE_TOTALS
    BASE_LINE=$(round2 "$1")
    BASE_REGION=$(round2 "$4")
    BASE_FUNC=$(round2 "$7")
    BASE_CRATES=$(crate_lines "$BASE_JSON")
fi

MD=$(mktemp)
trap 'rm -f "$MD"' EXIT

{
    echo "## Coverage"
    echo
    echo "Source-based coverage from \`cargo llvm-cov\` on stable (\`rustc -C instrument-coverage\`)."
    echo "The headline average is workspace **line %**. cargo-llvm-cov default filename exclusions apply (tests, examples, benches, \`target/\`, registry)."
    echo
    if [ -n "$BASE_JSON" ]; then
        echo "The coverage check fails when head line % is lower than the base, compared at two decimal places."
        echo
        echo "| Scope | Metric | Head | Base | Delta |"
        echo "| --- | --- | ---: | ---: | ---: |"
        echo "| workspace | line % | ${HEAD_LINE} | ${BASE_LINE} | $(delta2 "$HEAD_LINE" "$BASE_LINE") |"
        echo "| workspace | region % | ${HEAD_REGION} | ${BASE_REGION} | $(delta2 "$HEAD_REGION" "$BASE_REGION") |"
        echo "| workspace | function % | ${HEAD_FUNC} | ${BASE_FUNC} | $(delta2 "$HEAD_FUNC" "$BASE_FUNC") |"
        echo
        echo "### Per crate (line %)"
        echo
        echo "| Crate | Head | Base | Delta |"
        echo "| --- | ---: | ---: | ---: |"
        echo "$CRATES" | while IFS= read -r crate; do
            [ -n "$crate" ] || continue
            h=$(printf "%s\n" "$HEAD_CRATES" | lookup_crate "$crate")
            b=$(printf "%s\n" "$BASE_CRATES" | lookup_crate "$crate")
            h_pct=$(pct_of $(printf "%s" "$h" | awk '{ print $1, $2 }'))
            b_pct=$(pct_of $(printf "%s" "$b" | awk '{ print $1, $2 }'))
            echo "| \`$crate\` | ${h_pct} | ${b_pct} | $(delta2 "$h_pct" "$b_pct") |"
        done
    else
        echo "| Scope | Metric | Value |"
        echo "| --- | --- | ---: |"
        echo "| workspace | line % | ${HEAD_LINE} |"
        echo "| workspace | region % | ${HEAD_REGION} |"
        echo "| workspace | function % | ${HEAD_FUNC} |"
        echo
        echo "### Per crate (line %)"
        echo
        echo "| Crate | Line % |"
        echo "| --- | ---: |"
        echo "$CRATES" | while IFS= read -r crate; do
            [ -n "$crate" ] || continue
            h=$(printf "%s\n" "$HEAD_CRATES" | lookup_crate "$crate")
            h_pct=$(pct_of $(printf "%s" "$h" | awk '{ print $1, $2 }'))
            echo "| \`$crate\` | ${h_pct} |"
        done
    fi
} > "$MD"

cat "$MD"
if [ -n "$OUT_MD" ]; then
    cp "$MD" "$OUT_MD"
fi

if [ -n "$BASE_JSON" ]; then
    awk -v h="$HEAD_LINE" -v b="$BASE_LINE" 'BEGIN {
        if (h + 0 < b + 0) {
            printf "coverage-report: line coverage fell from %s%% to %s%%\n", b, h > "/dev/stderr"
            exit 1
        }
    }'
fi
