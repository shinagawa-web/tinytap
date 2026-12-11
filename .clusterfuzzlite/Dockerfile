FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:09aa2a034d12b1300ceb22e8b5daadce1d20d6d781cfa76513116c14a337cda4

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
