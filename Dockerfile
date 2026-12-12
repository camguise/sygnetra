FROM node:22-alpine AS assets
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/static/app.css ./web/static/app.css
COPY internal/http/templates ./internal/http/templates
COPY scripts ./scripts
RUN npm run build

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
COPY --from=assets /src/web/static/bundle.css /src/web/static/bundle.css
COPY --from=assets /src/web/static/htmx.min.js /src/web/static/htmx.min.js
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sygnetra ./cmd/sygnetra
RUN mkdir -p /out/data

FROM build AS test
RUN go test ./...

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sygnetra /sygnetra
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV DATA_DIR=/data
VOLUME ["/data"]
USER nonroot:nonroot
ENTRYPOINT ["/sygnetra"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 CMD ["/sygnetra", "healthcheck"]
