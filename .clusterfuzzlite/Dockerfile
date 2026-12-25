# The builder image of ClusterFuzzLite, with a nightly Rust and cargo-fuzz. Pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:7fdc970718a07947e79c44590bd26503ed46eb7c691fbef0214f7a9278c1d089
COPY . $SRC/daemonizr
WORKDIR $SRC/daemonizr
COPY .clusterfuzzlite/build.sh $SRC/
