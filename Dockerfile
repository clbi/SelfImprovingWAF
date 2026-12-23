FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/waf ./cmd/waf
# The new binary may be for another platform, so a second one reads it.
RUN CGO_ENABLED=0 \
    go run -trimpath -ldflags "-s -w -X main.version=$VERSION" ./cmd/waf sbom /out/waf >/out/waf.cdx.json
RUN mkdir -p /out/data /out/tmp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/waf /waf
COPY --from=build /out/waf.cdx.json /waf.cdx.json
COPY --from=build --chown=65532:65532 /out/data /data
# Large request bodies are buffered here while they are inspected.
COPY --from=build --chown=65532:65532 /out/tmp /tmp
USER 65532:65532
VOLUME /data
EXPOSE 80 443
ENTRYPOINT ["/waf"]
