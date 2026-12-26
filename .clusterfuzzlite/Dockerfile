FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:ae0f88057e6e43e8dba06f9e78e89ad10005ff6db5893f14eba61a26110272d7

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
