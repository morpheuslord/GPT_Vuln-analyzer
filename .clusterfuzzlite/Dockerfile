# Pinned by digest so a rebuilt upstream image cannot change the fuzzing toolchain silently.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:4eb7e47dca99e8881aeb3c35d54b50bdf8c44f38403ac21e4c11a3fa9b6201ef

# uv only turns uv.lock into a hash-locked requirements list for build.sh.
COPY --from=ghcr.io/astral-sh/uv:0.11.21@sha256:ff07b86af50d4d9391d9daf4ff89ce427bc544f9aae87057e69a1cc0aa369946 /uv /usr/local/bin/uv
COPY . $SRC/gva
# The image's `compile` step runs $SRC/build.sh, so the build script has to sit there.
COPY .clusterfuzzlite/build.sh $SRC/
WORKDIR $SRC/gva
