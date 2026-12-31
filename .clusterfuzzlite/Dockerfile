# The builder image of ClusterFuzzLite, with a nightly Rust and cargo-fuzz. Pinned by digest.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:d1be371c4cfc63cb13da67c661c551f84817db1e0dca6508818edd180843de60
COPY . $SRC/daemonizr
WORKDIR $SRC/daemonizr
COPY .clusterfuzzlite/build.sh $SRC/
