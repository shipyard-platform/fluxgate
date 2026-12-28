# Optional GFeature routing for hybrid pools

The filter uses the standard OFREP API of a trusted first-party gateway. Configure GFeature, other providers and their credentials at the gateway. No provider SDK, provider token or user attributes are required in FluxGate.

## Setup

1. Assign a unique pool name per trust boundary. See [example pool](../examples/Fluxgatefile.gfeature) and [mapping](../examples/gfeature-pools.json). The example is for an isolated test host. Do not add it to production without verifying both upstreams.
2. Set `FLUXGATE_GFEATURE_CONFIG` to a local JSON file readable by the service. Top-level keys match exact pool IDs. A missing variable or unmatched pool preserves the existing scheduler. A matched rule defaults to `enabled: false` and sends all requests to its default upstream.
3. Use an HTTPS origin controlled by the service owner. Keep the OFREP gateway outside the selected pool to avoid recursion. It must authenticate the configured session cookie. No other cookie, Authorization header, role or targeting data is copied to evaluation requests. Never configure an external vendor URL here.
4. Validate before restart. The policy file is read once at startup. SIGHUP reloads the proxy routes only.

```sh
export FLUXGATE_GFEATURE_CONFIG=examples/gfeature-pools.json
fluxgate validate --offline --strict-gitops -c examples/Fluxgatefile.gfeature
```

## Activation and rollback

Publish the string flag `xworkmate-web-canary-cohort` with default `stable` and an explicit `canary` treatment. This is a flag key, separate from the environment key `xworkmate_web_canary_cohort`. The Boolean `panel-ai-workspace-cloud-web` only controls Portal navigation.

Verify authenticated OFREP responses and the session cookie scope first. Set the rule's `enabled` to true and restart the process. Each eligible request makes one bounded POST to `/ofrep/v1/evaluate/flags/{key}`. Map the returned string or Boolean **value** to a configured upstream name. No response is cached between users. Apply to routes where this latency is acceptable. Static assets and the evaluation endpoint should use other pools.

A missing or ambiguous cookie, timeout, redirect, invalid response, error, unknown value or unavailable selected upstream selects the default. Upstreams must be healthy, have positive weight and have budget remaining. If the default is unavailable, return 503. There is no cross-lane retry after dispatch. Existing hybrid scheduling metrics identify the chosen upstream.

For immediate rollback set the cohort flag to stable. For a local override set `enabled: false` and restart. Removing the configuration restores ordinary weights (99/1 in the example), so first set canary weight to zero when retiring the filter. Validate with a new session and compare the upstream metrics. Neither rollback requires changing the Portal navigation flag.
