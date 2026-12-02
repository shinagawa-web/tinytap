FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:e94852ea1a2ab50a3a817f26c5583c3cb891ae2a38f3dcff630fe7f787dbe2f0

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
