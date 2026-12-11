# Used by GoReleaser (dockers_v2:), which places each prebuilt static binary at
# <os>/<arch>/qshift in the build context. distroless/static includes CA
# certificates for chain verification.
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/qshift /usr/local/bin/qshift
ENTRYPOINT ["/usr/local/bin/qshift"]
