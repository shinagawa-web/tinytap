FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:15e90944c23dd299ab12d3f658862f3353062907536873f462306ea22aaf6d1f

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
