FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:79244ddd8589062c056e5b46fe9de864b2a17cb42c34218b20237e04f1781ec7

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
