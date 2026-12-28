# FluxGate project constraints

Follow the [shared SDK boundary](https://github.com/shipyard-products/xworkspace-core-skills/blob/main/skills/engineering-standards/references/vendor-neutral-sdk-boundary.md). The gateway core follows the same rule as every application. Never link, bundle, inject or dynamically load a vendor SDK into the kernel or its default image.

- Prefer neutral OpenTelemetry/OTLP and OpenFeature/OFREP contracts. A built-in filter may implement neutral protocols. If a vendor SDK is indispensable, place it in an optional extension with its own dependency graph, build, artifact and release. A Cargo feature that links the SDK into the gateway does not satisfy this boundary.
- Keep application instrumentation in the source process. Export failures must not change application behavior. Verify builds with and without neutral telemetry, including runtime disable.
- Scope routing policies to explicitly configured pools. Authenticate on the trusted service. Keep credentials, identity attributes and raw payloads out of telemetry. Validate timeout, unavailable upstream, unmapped variant and rollback independently from application navigation. Check the scheduler weights before removing a policy.
- Check dependency graphs and release artifacts separately. Report unverified targets and pre-existing violations explicitly.
