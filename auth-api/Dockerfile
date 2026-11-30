FROM golang:1.25.0-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
COPY docs/index.html ./docs/index.html
RUN go generate .
RUN CGO_ENABLED=0 go build -trimpath -o /out/auth-api .

FROM scratch
COPY --from=build /out/auth-api /auth-api
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/auth-api", "-addr", "0.0.0.0:8080"]
