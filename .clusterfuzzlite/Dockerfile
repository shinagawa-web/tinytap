FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:b8d4d29e013b4ca958062f8c7e3d9ae42112a3188e80b32edf6ee71384cef5b4

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
