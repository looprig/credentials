# credentials

`github.com/looprig/credentials` models outbound credentials for Looprig
providers: which identities are configured, what each one may authorize, and
how a usable, time-bounded authority is acquired, refreshed and invalidated.
Sensitive state is never held here. It lives in a `secrets.Store`, and the
credential catalog keeps only a secret-free `secrets.Reference` to it.

Nothing is discovered implicitly. `Builder` has every dependency injected and
consults no environment variable, home directory, browser or package-level
registry.

## Status

Released and in use by `inference` and `llm`.

- The root package provides credential `Reference`s (`credential://provider/name`)
  and `Descriptor`s. A descriptor binds a source to one provider transport,
  scheme (`none`, `api_key`, `oauth`, `sigv4`, `workload_identity`) and usage
  class (`local`, `metered_api`, `subscription`).
- A `Source` hands out an immutable `Lease`. The lease carries an
  `httpauth.Authorizer` and an expiry, and a failed call can be reported back
  with `Source.Invalidate`.
- `Builder` builds a source from one catalog reference and does credential
  create and delete. It writes the secret state and the catalog record in the
  fixed order `StatePublisher` defines.
  `Reconcile` reports orphaned state and records whose state is missing.
- `catalog` is a local JSON catalog (`catalog.json`).
- `oauth` has provider-neutral mechanics for authorization-code-with-PKCE,
  device authorization, token parsing and a loopback callback listener.
- `refresh` has renewable sources with in-process (`NewProcessCoordinator`) or
  file-lock (`NewFileCoordinator`) refresh exclusion. A provider exchange
  classifies a failure by wrapping `ErrAmbiguousRotation` (the request may
  have been sent and the response lost), `ErrReauthenticationRequired` (the
  grant was rejected) or `ErrExchangeTemporary` (retry later). The first two
  are recorded durably in the state (`State.Recovery`), so no other source or
  process submits that refresh token again until a fresh sign-in replaces it.

Known limits:

- `catalog.Local` and `refresh.FileCoordinator` work on Linux and macOS only.
  They refuse on other platforms.
- Provider definitions such as endpoints, client identities and scopes are not
  in this module. They are supplied by provider packages, for example in `llm`.

## Install

```sh
go get github.com/looprig/credentials@latest
```

## Packages

| Package | Purpose |
|---|---|
| `credentials` | References, descriptors, catalog records, `Source`/`Lease`, `Builder`, reconciliation and errors. |
| `credentials/catalog` | Local, owner-only JSON catalog backend (`catalog.New(root)`). |
| `credentials/httpauth` | Call-scoped HTTP request authorizers (`Bearer`, `Header`, `None`). Depends only on `secrets`. |
| `credentials/oauth` | OAuth authorization-code (PKCE), device-flow, token and callback mechanics driven by a caller-supplied `Definition`. |
| `credentials/refresh` | Renewable sources over an opaque, versioned refresh `State`, plus refresh coordinators. |

## Usage

The simplest source authorizes nothing, for an unauthenticated local endpoint:

```go
descriptor, err := credentials.NewDescriptor(
	"local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "Local service",
)
if err != nil {
	return err
}
source, err := credentials.NewNoneSource(descriptor)
if err != nil {
	return err
}
defer source.Close()

lease, err := source.Acquire(ctx)
if err != nil {
	return err
}
if err := lease.Authorizer().Authorize(ctx, request); err != nil {
	return err
}
```

Runnable examples are in `examples/`. `catalog-selection` shows configuring
records and selecting one explicitly, `references` shows reference parsing,
`refresh` covers renewable sources, and `source-lifecycle` covers acquire and
close.

## Where it sits

Tier 1 in the Looprig workspace. Its only direct Looprig dependency is
`secrets`. Direct dependents are `inference` and `llm`.

## Development

The Go baseline is 1.26.11. Verify the module standalone:

```sh
GOWORK=off go test ./...
make check   # gofmt check, vet, staticcheck, gosec, govulncheck, race tests, build
```

Individual targets: `fmt`, `fmt-check`, `vet`, `test`, `check-staticcheck`,
`check-gosec`, `check-vuln`, `build`.

## License

Apache License 2.0. See [LICENSE](LICENSE).
