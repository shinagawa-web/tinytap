FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:d9b016b7e598a5eb005c642bf806ee1154fcc8e93655b57f62eea4d76d553325

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
