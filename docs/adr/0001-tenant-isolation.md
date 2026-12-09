# ADR 0001 — Separate Compose projects per tenant

Accepted. Each project deploys one tenant worker with its own credential mount, memory, token cache and published port. A single process managing multiple tenant identities would simplify routing but would also open every tenant key to a single process compromise. Separate projects add a port and deployment per tenant while preserving a common image and the existing reverse proxy configuration.
