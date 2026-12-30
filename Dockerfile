# syntax=docker/dockerfile:1
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY app ./app
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /gostarterx .

# This image has no shell and no other programs, and does not run as root.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /gostarterx /gostarterx
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/gostarterx"]
