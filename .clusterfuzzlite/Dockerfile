FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:0f5a23f3c8f236aaa8def44a3e2cdddcb67591738478500008fcf7fa1d27c8c3

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
