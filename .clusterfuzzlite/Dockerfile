# Pinned by digest so a rebuilt upstream image cannot change the fuzzing toolchain silently.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:30ece0bc85d3fb059d89931e509c5e3b367434de2fa69a23d83eed61e44fe6f6

COPY . $SRC/gva
# The image's `compile` step runs $SRC/build.sh, so the build script has to sit there.
COPY .clusterfuzzlite/build.sh $SRC/
WORKDIR $SRC/gva
