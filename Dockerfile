# ÁGORA API server image.
#
# Multi-stage, ending at distroless/static as a non-root user: the runtime layer
# has no shell, no package manager and no libc, so a remote-code-execution bug in
# the API has almost nothing to pivot to.
#
# The build stage keeps .git out (see .dockerignore) but the toolchain still
# stamps module information; -trimpath keeps absolute build paths out of the
# binary so the same source produces the same bytes on any machine.

FROM golang:1.27-bookworm AS build
WORKDIR /src

# Copy the module graph first so dependency download is cached independently of
# source edits.
COPY go.mod go.sum ./
RUN go mod download

# The build has no .git (the deploy copies the source without it and
# .dockerignore excludes it), so the toolchain cannot stamp the commit. The
# deploy passes github.sha instead and it is linked into internal/version, which
# discards anything that is not a full commit hash. Declared after the module
# download so a new commit does not invalidate the dependency cache.
ARG VCS_REVISION=""

COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-X github.com/felicabrera/agora/internal/version.revision=${VCS_REVISION}" \
      -o /out/agora-api ./cmd/agora-api

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/agora-api /usr/local/bin/agora-api
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agora-api"]
