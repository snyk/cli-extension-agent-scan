# CLI API Client

This CLI client is based off of the OpenAPI specification for the [tenants-service](https://github.com/snyk/tenants-service).

## Intent

This Go client provides API-level interactions with the Tenants Service.

## Directory Contents

This directory contains the following files that enable the above intent:

- `oapi.config.yaml`: Configuration file for the `oapi-codegen` utility; defines the resulting package name (`generated`), output path (`internal/generated/tenantsapi.gen.go`), and which components to generate (models and client).
- `gen.go`: defines the `go:generate` step to create the API client.
- `tenantsapi.go`: handwritten client wrapper around the generated Tenants API client.
- `internal/generated/tenantsapi.gen.go`: Generated Go API client and models for the Tenants Service.
- `2024-10-15/`:
    - `spec.yaml`: OpenAPI specification for the `2024-10-15` version of the Tenants API.
    - `generated.txt`: contains the fetched YAML's SHA and timestamp.

## Usage

- Update `pkg/agentscan/helpers/tenantsapi/2024-10-15/spec.yaml` (and `generated.txt`) from `snyk/tenants-service` when refreshing the spec.
- `cd pkg/agentscan/helpers/tenantsapi/`
- Run `oapi-codegen -config oapi.config.yaml 2024-10-15/spec.yaml` (or `go generate` if `github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen` is configured as a Go tool) to regenerate `internal/generated/tenantsapi.gen.go`.
