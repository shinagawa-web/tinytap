FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:d8d5d20bfaa5cab49ab4bdd652e693955f1f6ae0b66fe5ad02f4fca6072b1dc5

COPY . $SRC/tinytap
WORKDIR $SRC/tinytap
COPY .clusterfuzzlite/build.sh $SRC/
