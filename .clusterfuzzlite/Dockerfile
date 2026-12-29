## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## ClusterFuzzLite C/C++ Dockerfile.
## https://google.github.io/clusterfuzzlite/build-integration/c-cpp-lang/
##
## Image: gcr.io/oss-fuzz-base/base-builder.
##
## Trust root - this image path is the canonical C/C++ base for
## OSS-Fuzz / ClusterFuzzLite, published by Google's OSS-Fuzz
## project. The Dockerfile that produces this image lives in the
## OSS-Fuzz repo; the language-specific guide tells integrators to
## use this exact path:
##   https://github.com/google/oss-fuzz/tree/master/infra/base-images/base-builder
##   https://google.github.io/oss-fuzz/getting-started/new-project-guide/
##
## Digest resolved from the 'ubuntu-24-04' tag via the registry manifest
## API docker-content-digest header (verification step, not trust source):
##   https://gcr.io/v2/oss-fuzz-base/base-builder/manifests/ubuntu-24-04
##
## The ubuntu-24-04 tag matches the Ubuntu release of
## clusterfuzzlite-run-fuzzers:v1, so binaries built here load in the run
## container.
FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04@sha256:537cfa3365da273fdf71647f1a3d88da11322020e234e3378a530f9f5ada1b36

## Install kloak's build deps. The base image is Ubuntu-based, so
## apt works. wayland-protocols + libwayland-bin are needed for the
## wayland-scanner protocol codegen step the Makefile normally
## performs; see ci/cfuzz-build.sh for the codegen invocation.
RUN apt-get update && \
    apt-get install --yes --no-install-recommends \
      libinput-dev \
      libevdev-dev \
      libwayland-dev \
      libxkbcommon-dev \
      libcap-dev \
      libwayland-bin \
      wayland-protocols \
      pkg-config && \
    rm -rf /var/lib/apt/lists/*

COPY . $SRC/kloak
COPY .clusterfuzzlite/build.sh $SRC/build.sh
WORKDIR $SRC/kloak
