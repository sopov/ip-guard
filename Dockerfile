FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/ip-guard ./cmd/ip-guard

FROM gcr.io/distroless/base-debian12
WORKDIR /app
COPY --from=build /out/ip-guard /app/ip-guard
EXPOSE 9000
ENTRYPOINT ["/app/ip-guard","-addr=:9000","-rules=/app/configs/rules.yml","-cache_ttl=120"]