# The builder image of ClusterFuzzLite, with a nightly Rust and cargo-fuzz. Pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:a7dbc7e68e33c4cc6b5fb4457cfbd0403fa9817306903e4fb1e15fed5bf3cf93
COPY . $SRC/daemonizr
WORKDIR $SRC/daemonizr
COPY .clusterfuzzlite/build.sh $SRC/
