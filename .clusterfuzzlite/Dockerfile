# The builder image of ClusterFuzzLite, with a nightly Rust and cargo-fuzz. Pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:503035e2840f0e084684762b6b1ba4e5bde4a9999f2246ce9d4772f670812ea2
COPY . $SRC/daemonizr
WORKDIR $SRC/daemonizr
COPY .clusterfuzzlite/build.sh $SRC/
