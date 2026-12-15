#!/usr/bin/env bash
# Reports the size of the core (core/src/*.rs and src/*.rs) and of the Enterprise Edition (ee/src/*.rs):
# lines that are not blank, without the #[cfg(test)] modules and the *_tests.rs files.
# There is no line cap; the numbers stay visible in CI.
set -euo pipefail
cd "$( dirname "${BASH_SOURCE[0]}" )/.."

count_lines( ) {
    local file
    for file in "$@"; do
        case "${file}" in *_tests.rs) continue ;; esac
        [ -f "${file}" ] && awk '/^#\[cfg\(test\)\]/{exit} {print}' "${file}"
    done | grep -cv '^\s*$' || true
}

echo "core: $( count_lines core/src/*.rs src/*.rs ) non-blank lines"
echo "ee: $( count_lines ee/src/*.rs ee/src/bin/*.rs ) non-blank lines"
