#!/bin/bash
# Builds the fuzz targets of daemonizr for ClusterFuzzLite. The builder image runs it with
# SRC (the source) and OUT (where the fuzzers and their seed corpora go) set.
set -eu

cd "$SRC/daemonizr"
cargo fuzz build -O --debug-assertions

targets=$(cargo fuzz list)
if [ -z "$targets" ]; then
    echo "cargo fuzz list named no target" >&2
    exit 1
fi

triple=$(rustc -vV | sed -n 's/^host: //p')
target_dir="fuzz/target/$triple/release"
for name in $targets; do
    cp "$target_dir/$name" "$OUT/"
    # ClusterFuzzLite unpacks <target>_seed_corpus.zip before it fuzzes.
    if [ -d "fuzz/seed_corpus/$name" ]; then
        zip -j -q "$OUT/${name}_seed_corpus.zip" "fuzz/seed_corpus/$name"/*
    fi
done
