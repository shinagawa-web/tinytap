FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:a581faf82bde01749602d9fb004b59e1e49bb0e07513b8855964cfaca6872c74

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
