# The builder image of ClusterFuzzLite, with a nightly Rust and cargo-fuzz. Pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:a31c846ff55a025774ff295f6d9167d3741dccd8dece639ec77f66450c082499
COPY . $SRC/daemonizr
WORKDIR $SRC/daemonizr
COPY .clusterfuzzlite/build.sh $SRC/
