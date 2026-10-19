# abstraction-credentials

*For applications that name a stored key on a call. Operators store keys as
[Register and use a credential](#register-and-use-a-credential) shows.*

A person stores a credential once, through the command line or the Panel. An
application holds the credential's name. The service holds the secret, applies
it to each request inside the service, and only for the targets the credential
names.

## Example

```go
chat, err := facade.Discover().ResolveInferenceChat(ctx, facade.Requirements{})
reply, err := chat.Complete(ctx, inference.Request{
	Model: "openrouter/anthropic/claude-sonnet-4.5",
	Messages: []inference.Message{
		{Role: inference.RoleUser, Parts: []inference.Part{{Kind: inference.PartKindText, Text: "hello"}}},
	},
	Credential: "openrouter", // the name only; the service holds the secret
})
```

The full program is in [The rule](#the-rule), and [Hosted model use](#hosted-model-use) registers `openrouter`.

A stored credential is applied only by the OA consumers registered today:
download's HTTP execution, the model resolver, and each inference modality
— chat, embed, transcription, speech, image and live (CONTRACT.md's
[Consumers](CONTRACT.md#consumers) table). An application's own HTTP calls keep
their key in the operating system's own credential store.

The [permission journey](https://github.com/openabstractions/abstractions/blob/main/examples/rights-playground/README.md)
walks through named Use, separate raw-value Read, one/all scope and full
control.

## The rule

A person registers a secret with `openabstractions credentials add` or the
Panel's Credentials page. No other path stores one: the CLI refuses a secret
in a command argument and reads it from a terminal with echo off or from
standard input.

An application holds a name, for example `github-download`. The
[private release download fixture](#private-release-download-fixture) puts it
on a download request, alongside ordinary artifact identity:

```go
spec := request.Encode(&request.Request{
	Artifact: request.Artifact{Size: expectedBytes, Digest: expectedDigest},
	Sources: []request.Source{{Scheme: "http", Locator: assetURL, Credential: "github-download"}},
})
submission := api.Submission{Identity: retainedIdentity, Kind: "download", Spec: spec,
	RequiredGuarantees: append(slices.Clone(api.AdmissionGuarantees), request.ScopedCredentialGuarantees...)}
```

The app requests downloads and never reads or manages credential values. The
receiving services check permission and host scope on the explicit
`credentials@2` route.

A hosted inference application can likewise name `openrouter` on its request:

```go
package main

import (
	"context"
	"log"

	facade "github.com/openabstractions/abstraction-facade/go"
	inference "github.com/openabstractions/abstraction-inference/go/client"
)

func main() {
	ctx := context.Background()
	chat, err := facade.Discover().ResolveInferenceChat(ctx, facade.Requirements{})
	if err != nil {
		log.Fatal(err)
	}
	reply, err := chat.Complete(ctx, inference.Request{
		Model: "openrouter/anthropic/claude-sonnet-4.5",
		Messages: []inference.Message{
			{Role: inference.RoleUser, Parts: []inference.Part{{Kind: inference.PartKindText, Text: "hello"}}},
		},
		Credential: "openrouter",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Println(reply.Outcome)
}
```

`Request.Credential` names a registration the person already made and scoped
to `abstraction.inference/chat@1`. The runtime turns the name into a header
inside the service that calls the provider. The application process holds
`"openrouter"` and nothing more.

`abstraction.credentials/holder.manage` is an operator right: registration,
rotation, revocation. The runtime grants it, at installation, to
its own operator programs, the command line and the Panel, and to nothing else.
An application gets `holder.manage` only through a rule a person grants
explicitly.

A credential an application names but that was never registered reads
`unknown`. A credential that exists but carries no rule for that application,
host or consumer reads `forbidden` on the credential manager's calls (`Store`,
`Rotate`, `Revoke`, `List`, `Audit`) and `not_permitted`, `target_refused` or
`consumer_refused` on `Apply` ([Outcomes](CONTRACT.md#outcomes)). The
application logs the outcome word and tells the person to register or scope
the credential.

## Obtain

- **Go.** `go get github.com/openabstractions/abstraction-credentials/go`.
  The module is published under `go/v*` tags, and `go get` resolves the
  newest. Standard library plus
  [abstraction-identity](https://github.com/openabstractions/abstraction-identity)
  (which brings `golang.org/x/sys`).
- **Other languages.** Generated protocol packages live under `cpp/`, `py/`,
  `rs/` and `javascript/`; shared transports come with the facade.

Applications resolve the credential manager, `holder@2`, and the
[applier](https://openabstractions.github.io/reference.html#concept-credentials.applier-service),
`applier@2`, through the facade's `ResolveCredentialsHolderV2` and
`ResolveCredentialsApplierV2`, the same way every other capability resolves.
An application holding no operator right calls neither: it names a registered
credential on the request of the capability that consumes it, as
`Request.Credential` does for inference above.

## Register and use a credential

Install the runtime first: https://openabstractions.org/adopt.html

The CLI reads values from a terminal with echo disabled or from standard input.
It refuses a secret in command arguments.

### Private release download fixture

The [`private-release-download`](https://github.com/openabstractions/abstractions/tree/main/examples/rights-playground/cmd/private-release-download)
adopter uses the public download and Job APIs. Its request carries a credential
name and the expected artifact size and digest. The runtime applies the saved
value; the app has no credential reader, registration, or value input. Its
README describes the setup and arguments.

An authorized operator registers a source-host token:

```console
openabstractions credentials add github-download \
  --target api.github.com \
  --for abstraction.download/http-execution@1 \
  --from-stdin
```

Permit the app's named Use through the typed permission controls and select a
runtime offering `abstraction.download/credentials@2`. Registration alone grants
no application permission. The Credentials page's **GitHub private downloads**
row saves or replaces this same host-bound credential. A redirect outside the
bound host receives no Authorization header, and a private asset there may
refuse.

### Hosted model use

```console
openabstractions credentials add openrouter \
  --target openrouter.ai \
  --for inference \
  --use-by /absolute/path/to/application \
  --from-stdin
```

`--target` covers the named host. List each additional host with another
`--target`. `--for` names every service
contract allowed to apply the credential. `--for inference` names the six
inference modalities (chat, embed, transcription, speech, image and live) and
the router's hosted model listing, the rows `openabstractions credentials
--help` stars. A single contract is spelled with its version, such as
`--for abstraction.inference/chat@1`; the rights layer spells actions
(`abstraction.router/route`) and resources (`abstraction.router/routes`)
without it. Naming only `chat@1` leaves the other modalities unable to apply
the credential (`/v1/embeddings` among them). `--use-by` creates the
exact-program apply rule for the application. Repeat each option when the
scope contains more than one value.

A hosted model server can reference the same name:

```console
openabstractions inference server add openrouter \
  --base https://openrouter.ai/api/v1 \
  --api openai-compatible \
  --credential openrouter
```

Inspect metadata and attributed use without reading the value:

```console
openabstractions credentials list --json
openabstractions credentials audit --json
```

Rotate in place with `credentials rotate openrouter --from-stdin`. Revoke with
`credentials revoke openrouter`; revocation destroys the stored value, retains
a tombstone and stops later applications before provider I/O.

## Service contracts

| Contract | Used by |
| --- | --- |
| `abstraction.credentials/holder@1` (prose name credential manager) | User or operator registration, listing, rotation, revocation and audit |
| [`abstraction.credentials/applier@1`](https://openabstractions.github.io/reference.html#concept-credentials.applier-service) | A designated service applying one named credential to one target |
| `abstraction.credentials/holder@2` | Management of saved application secrets under typed named-secret permissions |
| `abstraction.credentials/applier@2` | Applying a named secret under typed named-use permissions |
| `abstraction.credentials/reader@1` | A granted program reading one named secret's value (CRED-S2) |
| `abstraction.credentials/manager@1` | The next version of `holder@1` and `holder@2` (CRED-S7) |
| `abstraction.credentials/applier@3` | The next version of `applier@1` and `applier@2` (CRED-S7) |
| `abstraction.credentials/reader@2` | The next version of `reader@1` (CRED-S7) |

[CONTRACT.md](CONTRACT.md) defines validation, authorization, expiry, audit and
failure behavior. [credentials.thrift](credentials.thrift) is the schema.

## Go provider

`credentials.Holder` owns records, revisions, tombstones, expiry, loss and a
bounded audit journal. It stores metadata in an explicit state file and secret
bytes in exactly one configured backend.

Available backends are the Windows DPAPI-sealed file store a fresh Windows
state binds to, Windows Credential Manager for state already bound to it, Linux
Secret Service, an explicit Linux file backend for controlled deployments, and
macOS Keychain with cgo. A credential manager with no backend returns `no_secure_store`.
Machine-wide runtimes also return `no_secure_store` because these stores are
per-account.

`service.Listen` serves Holder and the [credential applier service](https://openabstractions.github.io/reference.html#concept-credentials.applier-service)
over shared framed IPC. Every call is
authorized. Check and Apply additionally require an enforcer designation for
the calling service. `client.Holder` and `client.Applier`
(`github.com/openabstractions/abstraction-credentials/go/client`) are typed
Go clients.

## Current limits

- Protected IPC calls require trustworthy program identity. macOS binds
  protected calls to [Program](https://openabstractions.github.io/reference.html#concept-identity.listener-program-need)
  proof over XPC; the Unix-socket path refuses them. Of the published `go/v*`
  tags, `go/v0.3.0` is the first whose tree carries XPC.
- The explicit Linux file backend protects a controlled state directory with
  file permissions. Operators choose it deliberately; the production default is
  the platform secure store.
- Credential application is scoped by exact program path. Interpreters such as
  Python share one executable identity across scripts unless a stronger host
  boundary supplies a narrower subject.

## Requirements and licence

The Go implementation requires Go 1.26 or newer. Platform backends carry their
own OS requirements. Apache-2.0; see [LICENSE](https://github.com/openabstractions/abstraction-credentials/blob/main/LICENSE).

## Status

Published holder@1/holder@2 and applier@1/applier@2 retain their original
`Registration`, `Rotation`, `Scope` and `Use` codec inputs. Their Holder
validation returns typed `invalid` results before secret or storage effects.
The explicitly selected scoped services retain their native caller, designated
enforcer and typed permission checks at the same receiving owners.

<!-- BEGIN GENERATED PERMISSION DEFINITIONS -->

## Permission definitions

Generated from the existing compiled catalogue. [RIGHTS.json](RIGHTS.json) contains the complete action/profile records, disclosure, lifecycle, first-use behavior, selector support and finite bundles.

This reference records compiled receiving support; RIGHTS.json names the compilation context. A connected runtime advertises current availability and selector support. These definitions supply no grant.

| Action | Resource profile | Owning operations | First-use targets | Compiled receiver |
|---|---|---|---|---|
| `abstraction.credentials/apply` | `abstraction.credentials/named-use@1` | `abstraction.credentials/applier@1#Check`, `abstraction.credentials/applier@1#Apply` | Legacy `exact` | served in compiled context |
| `abstraction.credentials/apply` | `abstraction.credentials/named-use@2` | `abstraction.credentials/applier@2#Check`, `abstraction.credentials/applier@2#Apply` | One, All | served in compiled context |
| `abstraction.credentials/holder.manage` | `abstraction.rights/legacy-exact-string@1` | `abstraction.credentials/holder@1#Store`, `abstraction.credentials/holder@1#Rotate`, `abstraction.credentials/holder@1#Revoke` | `none` | served in compiled context |
| `abstraction.credentials/holder.read` | `abstraction.rights/legacy-exact-string@1` | `abstraction.credentials/holder@1#List`, `abstraction.credentials/holder@1#Audit` | `none` | served in compiled context |
| `abstraction.credentials/secret.create` | `abstraction.credentials/named-secret@1` | `abstraction.credentials/holder@2#Store` | One, All | served in compiled context |
| `abstraction.credentials/secret.metadata.read` | `abstraction.credentials/named-secret@1` | `abstraction.credentials/holder@2#Metadata` | One, All | served in compiled context |
| `abstraction.credentials/secret.read` | `abstraction.credentials/named-secret@1` | `abstraction.credentials/reader@1#Read` | One, All | served in compiled context |
| `abstraction.credentials/secret.revoke` | `abstraction.credentials/named-secret@1` | `abstraction.credentials/holder@2#Revoke` | One, All | served in compiled context |
| `abstraction.credentials/secret.rotate` | `abstraction.credentials/named-secret@1` | `abstraction.credentials/holder@2#Rotate` | One, All | served in compiled context |

The finite `abstraction.credentials/full-control@1` bundle contains these exact action/profile pairs:

- `abstraction.credentials/apply` on `abstraction.credentials/named-use@2`
- `abstraction.credentials/secret.create` on `abstraction.credentials/named-secret@1`
- `abstraction.credentials/secret.metadata.read` on `abstraction.credentials/named-secret@1`
- `abstraction.credentials/secret.read` on `abstraction.credentials/named-secret@1`
- `abstraction.credentials/secret.revoke` on `abstraction.credentials/named-secret@1`
- `abstraction.credentials/secret.rotate` on `abstraction.credentials/named-secret@1`

Use, raw value Read, Create a new slot, Rotate its value, Delete its value with retained revoked metadata, and named metadata Read. Raw Read lets this app export, copy or use the secret elsewhere. This frozen six-operation list includes no enumeration, policy administration, future operation, profile version or runtime-managed local key.

<!-- END GENERATED PERMISSION DEFINITIONS -->
