# Cross-component architecture: schema and decision record

**For:** service owners and reviewers. **You will:** declare components, the data that moves between
them and the trust boundaries they sit behind, then read the resulting security impact of a change.

[← Documentation index](README.md)

## Decision record (ADR-001)

**Context.** Tsumikai extracts routes, Terraform resources and workflows from code, and assesses
declared invariants with `applies_to`. That covers an endpoint, but not the worker, queue, shared
repository or object storage that a request reaches afterwards. An invariant can name several such
components, but the relationships between them are not represented, so a change in a worker cannot be
traced to the API invariant it helps enforce.

**Decision.** Add three optional top-level keys to `model.yaml`: `components`, `flows` and
`trust_boundaries`. Components have stable ids and optional repository path globs. Flows are directed
edges named by an id, with endpoints referencing component ids and an explicit provenance. Trust
boundaries are named sets of component ids. The result is a directed graph walked in both directions
from the components a change touches. Invariants may name flows and components in addition to
`applies_to`.

**Compatibility.** All three keys are optional. A model that only uses `applies_to` produces no graph,
and its assessment, threat fingerprints and verdict are unchanged. New invariant keys are optional too,
and do not alter the fingerprint of an existing invariant. Model inputs are still read from the target
branch: an architecture edited in the change is shown as a proposal, and its declarations are compared
so that removed or moved relationships are visible.

**Consequences.** Owners, not the tool, decide what a component is and which data crosses an edge.
Inferred relationships are kept out of the confirmed set. Coverage is explicit: changed source files
that match no component path are listed rather than silently ignored. The graph is small and
deterministic, so it is cheap to walk; it does not attempt framework discovery.

## Schema

```yaml
components:                       # stable identity, type and repository ownership
  - id: exports-api
    type: service                 # service | worker | queue | data_store | database | storage | external
    name: Exports HTTP API        # optional human label
    paths: ["src/api/*"]          # optional globs on repository paths

flows:                            # directed data flow
  - id: export-request
    source: exports-api           # component id
    destination: export-queue     # component id
    data: [tenant_identifier, export_identifier]
    origin: declared              # declared (default) | observed | inferred
    confidence: confirmed         # confirmed | provisional; inferred forces provisional

trust_boundaries:
  - id: tenant-edge
    name: Tenant to platform
    components: [exports-api]     # members sharing this trust level
```

| Rule | Behaviour |
|---|---|
| Identities | Component, flow and boundary ids must be non-empty and unique. Other keys are rejected as misspellings. |
| References | A flow's `source` and `destination`, a boundary's `components`, and an invariant's `flows` or `components` must name declared ids. Anything else is an input error with the offending id in the message, and `check` gives no verdict. |
| Provenance | `declared` and `observed` relationships may be confirmed. An `inferred` flow is always provisional and is reported as an unresolved architectural assumption. |
| Trust boundary | A flow crosses a boundary when exactly one endpoint is a member. An added, removed or changed boundary is reported for review. |
| Direct impact | A component is directly affected when a changed file matches one of its path globs, when its declaration changed, or when it is an endpoint of a changed flow or a member of a changed boundary. |
| Indirect impact | Tsumikai walks upstream (who reaches it) and downstream (what it reaches) through flows, recording the shortest path of flow ids. A visited set means cycles terminate and are reported once. |
| Added or removed relationships | Added and removed flows and changed flow endpoints are listed and held for review; their endpoints remain in scope for this change. A designated reviewer clears these items (`--reviewed-by`, as with coverage gaps). |
| Removed or changed components | A removed component, or one whose `type` or `paths` changed, is held for review in the same way. A flow that is still declared but whose endpoint component is gone is treated as a removed flow. Deleting `model.yaml` counts as removing everything it declared. An added component on its own is listed and not held. |
| Coverage | Changed source files that match no component are listed under incomplete architectural coverage. Test files are not counted. Components without `paths`, such as queues, still take part in flows. |

## Complete example

The application serves an export request, queues it, processes it in a worker and stores the result.
This is the architecture the issue proposes, expressed with stable ids. The repository's runnable
example service uses the same schema in `examples/exports-api/.tsumikai/model.yaml`.

```yaml
components:
  - id: exports-api
    type: service
    paths: ["src/api/"]
  - id: export-worker
    type: worker
    paths: ["src/workers/"]
  - id: export-queue
    type: queue
  - id: export-storage
    type: data_store

flows:
  - id: export-request
    source: exports-api
    destination: export-queue
    data: [tenant_identifier, export_identifier]
    origin: declared
  - id: export-processing
    source: export-queue
    destination: export-worker
  - id: export-persistence
    source: export-worker
    destination: export-storage
    data: [tenant_identifier, export_bytes]
  - id: storage-audit
    source: export-storage
    destination: exports-api
    origin: inferred                 # provisional until an owner confirms it

trust_boundaries:
  - id: tenant-edge
    name: Tenant to platform
    components: [exports-api]
  - id: platform-data
    name: Platform-managed data
    components: [export-storage]

invariants:
  - id: INV-TENANT-001
    statement: An export belongs to exactly one tenant through creation, processing and download.
    applies_to: ["/exports*"]
    flows: [export-processing, export-persistence]
    required_controls: [CTL-TENANT-ISOLATION]
    severity: critical
```

A change to `src/workers/` now identifies `export-worker` directly, `export-queue` upstream and
`export-storage` downstream, reports `export-processing` as affected, names `platform-data` as the
affected trust boundary, and lists `INV-TENANT-001` with `CTL-TENANT-ISOLATION` as requiring a passing
test bound to that invariant. The inferred `storage-audit` flow is reported as unresolved, never as
evidence that the relationship exists. If `export-processing` is removed in the change, the removal is
listed and held for review, and both of its endpoints stay in scope.

## Reading the result

`tsumikai check --format markdown` adds a "Cross-component architecture" section with counts, direct
and indirect components, affected flows and boundaries, invariants, controls requiring reassessment,
unresolved assumptions, cycles and unmapped files. Console output carries a one-line summary when the
change touches the architecture. The
machine-readable decision has `architecture` at the top level and `impact.architecture` when a base
was supplied. `tsumikai impact --format json` prints the same impact object, and `tsumikai architecture`
prints the architecture summary followed by the declared components, flows (with the boundaries each
crosses) and trust boundaries. Added, removed and changed flows and trust boundaries, and removed and
changed components, appear in `gate_items` as review items with `ARCH-` rule ids; a designated reviewer
clears them (`--reviewed-by`).

Run `tsumikai validate` after editing these keys: it reports unknown fields, duplicate ids, unknown
component types (a warning), invalid references and contradictions between provenance and confidence.
