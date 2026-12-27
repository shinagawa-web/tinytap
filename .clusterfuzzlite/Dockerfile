FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:93a3b5744ecba47ca6eea0019b05f6b4f6d7d90ced07112d01c5ebe63a310eb3

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
