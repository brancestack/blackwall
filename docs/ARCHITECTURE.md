# Blackwall Architecture

Blackwall starts as a modular monolith. The first goal is to keep the code simple,
testable, and ready to grow without splitting into services too early.

## Initial Modules

- `system`: service health and operational endpoints.
- `security`: Spring Security configuration and, later, JWT filters.
- `auth`: registration, login, token issuing, and password flow.
- `user`: users, roles, and account status.
- `policy`: authorization policies and business access rules.
- `agent`: AI agents controlled by Blackwall, including health, fingerprint, and containment status.
- `audit`: traceable records of sensitive actions.
- `common`: shared exceptions, responses, and cross-cutting helpers.

## First Milestone

1. Run the empty application. Done.
2. Validate H2, Swagger, and the status endpoint. Done.
3. Add the `user` module. Done.
4. Add registration and login. Done.
5. Protect private endpoints with JWT. Done.
6. Add the initial `policy` module. Done.
7. Add append-only audit events with hash chaining. Done.
8. Add environment profiles and Flyway migrations. Done.
9. Add AI agent containment with fingerprint and heartbeat. Done.
10. Run with PostgreSQL through Docker Compose.

## Current Endpoints

- `GET /api/v1/system/status`: public health-style API status.
- `POST /api/v1/users`: public development endpoint for user creation.
- `POST /api/v1/auth/login`: validates credentials and returns a JWT bearer token.
- `GET /api/v1/auth/me`: protected endpoint that returns the authenticated JWT principal.
- `POST /api/v1/policies`: protected ADMIN endpoint for creating access policies.
- `POST /api/v1/policies/evaluate`: protected endpoint that evaluates the current user's role against a resource/action pair.
- `POST /api/v1/policies/agents`: protected ADMIN endpoint for creating agent-specific access policies.
- `GET /api/v1/audit-events`: protected ADMIN endpoint that lists the latest audit events.
- `POST /api/v1/agents`: protected ADMIN endpoint for registering AI agents.
- `GET /api/v1/agents`: protected ADMIN endpoint for listing AI agents.
- `GET /api/v1/agents/{id}/risk`: protected ADMIN endpoint for viewing an agent's risk state and recent audit events.
- `GET /api/v1/agents/incidents`: protected ADMIN endpoint for listing the latest agent incident cases.
- `GET /api/v1/agents/{id}/incidents`: protected ADMIN endpoint for listing incident cases for one agent.
- `POST /api/v1/agents/{id}/heartbeat`: protected endpoint for agent health/fingerprint checks.
- `POST /api/v1/agents/{id}/quarantine`: protected ADMIN endpoint for manual containment.
- `POST /api/v1/agents/{id}/revoke`: protected ADMIN endpoint for permanent revocation.
- `POST /api/v1/agents/{id}/revoke-tokens`: protected ADMIN endpoint for invalidating all current agent JWTs.
- `POST /api/v1/agents/{id}/confirm-compromise`: protected ADMIN endpoint for confirming compromise and enforcing containment.
- `POST /api/v1/agents/{id}/clear-suspicion`: protected ADMIN endpoint for marking an open suspicion as false positive.
- `POST /api/v1/agents/{id}/resolve-incident`: protected ADMIN endpoint for closing a confirmed or false-positive incident.
- `POST /api/v1/agent-auth/login`: public endpoint for agent credential exchange.
- `POST /api/v1/agent-auth/challenge`: public endpoint for issuing a short-lived heartbeat challenge after validating agent credentials.
- `POST /api/v1/agent-auth/heartbeat`: protected AGENT endpoint for authenticated heartbeat.
- `POST /api/v1/agent-auth/policies/evaluate`: protected AGENT endpoint that evaluates the current agent against a resource/action pair.

## Policy V1 Rules

- Policies are matched by `role`, `resource`, and `action`.
- `resource` and `action` are normalized to uppercase.
- `DENY` wins over `ALLOW`.
- If no policy matches, the decision is `DENIED`.
- Agent-specific policies are matched by `agentId`, `resource`, and `action`.
- Agent-specific policy evaluation checks containment status before matching policies.
- `QUARANTINED` or `REVOKED` agents are denied at policy level if they reach evaluation.
- Stale agent JWTs are rejected earlier by the security filter when their `securityVersion` no longer matches the database.

## Audit V1 Rules

- Audit events are append-only from the application perspective.
- Each event stores `previousHash` and `eventHash`.
- The first event starts from `GENESIS`.
- Hashes are generated with SHA-256 from event type, actor, resource, action, metadata, and previous hash.
- This creates a local ledger-style chain that can later be anchored externally.
- Token revocations are explicit audit events, not only side effects on agent state.
- `AGENT_TOKENS_REVOKED` metadata includes the new `securityVersion`, agent status, trigger, and reason.
- Agent challenges are audited through `AGENT_CHALLENGE_ISSUED`, `AGENT_CHALLENGE_ACCEPTED`, and `AGENT_CHALLENGE_REJECTED`.
- Containment responses are audited through `AGENT_CONTAINMENT_ENFORCED`, including the defensive actions applied.
- Incident workflow events are audited through `AGENT_INCIDENT_OPENED`, `AGENT_INCIDENT_CONFIRMED`, `AGENT_INCIDENT_FALSE_POSITIVE`, and `AGENT_INCIDENT_RESOLVED`.

## Blockchain Readiness

Blockchain should remain outside the core application for now. The audit module should expose a stable stream of event
hashes, and a future adapter can periodically anchor a checkpoint hash to an external chain. That keeps the current API
fast and testable while preserving a path toward tamper-evidence beyond the database.

## Database Strategy

- `dev` profile uses H2 in PostgreSQL compatibility mode.
- `postgres` profile uses PostgreSQL through environment variables.
- Flyway owns schema creation through versioned migrations.
- Hibernate runs with `ddl-auto: validate`, so entity/schema drift fails fast.

## Local Database Commands

Run with H2:

```powershell
.\gradlew.bat bootRun
```

Start PostgreSQL:

```powershell
docker compose up -d
```

Run with PostgreSQL:

```powershell
.\gradlew.bat bootRun --args='--spring.profiles.active=postgres'
```

## Agent Containment V1

- Agents are separate from human users.
- Agent statuses are `ACTIVE`, `SUSPICIOUS`, `QUARANTINED`, and `REVOKED`.
- Agents have a `riskScore` from `0` to `100`.
- Agents have a `trustScore` derived from risk, also from `0` to `100`.
- Agents have a `securityVersion` used to invalidate existing agent JWTs immediately.
- Each agent has a registered `fingerprintHash`, calculated by Blackwall from a structured fingerprint payload.
- The fingerprint payload currently includes `agentVersion`, `environment`, `runtimeId`, and `configHash`.
- Clients do not submit the final trusted hash directly; they submit runtime signals and Blackwall canonicalizes and hashes them with SHA-256.
- Each agent has its own `clientSecret`, stored only as a BCrypt hash.
- Agents authenticate through `POST /api/v1/agent-auth/login` and receive an agent-scoped JWT.
- Agent JWTs include the current `securityVersion`.
- Every authenticated agent request compares the token `securityVersion` with the current database value.
- Heartbeats require a short-lived one-use challenge issued through `POST /api/v1/agent-auth/challenge`.
- Challenge issuance validates the agent `code` and `clientSecret`; only a hash of the challenge is stored.
- Challenge rejection is audited and increases risk.
- Unknown challenges and challenge response mismatches are treated as strong compromise signals.
- A single strong signal moves the agent to `SUSPICIOUS`; automatic containment requires accumulated confirmation.
- Admins can manually revoke all current tokens for an agent through `POST /api/v1/agents/{id}/revoke-tokens`.
- Quarantine and permanent revocation also increment `securityVersion`, which invalidates older agent tokens.
- Every `securityVersion` increment records `AGENT_TOKENS_REVOKED` with a trigger such as `MANUAL_TOKEN_REVOCATION`, `MANUAL_QUARANTINE`, `MANUAL_REVOKE`, or `AUTO_QUARANTINE`.
- Heartbeat with the expected calculated fingerprint keeps the agent active.
- Heartbeat with a different calculated fingerprint adds risk and moves the agent to `SUSPICIOUS`.
- Critical challenge failure adds risk and moves the agent to `SUSPICIOUS`.
- Confirmed compromise through accumulated risk quarantines the agent, revokes active tokens, and denies future agent policy access.
- Quarantined or revoked agents cannot get new agent tokens.
- Heartbeats from quarantined or revoked agents add risk and are rejected from the containment perspective.
- Quarantine, token revocation, and permanent revoke actions are audited.
- This protects against the case where a token is still valid but the running agent no longer matches the trusted identity.
- This is intentionally separate from JWT validation: a valid token proves a credential exchange happened, while the fingerprint proves the current runtime still looks like the registered agent.

## Risk V1

- Fingerprint mismatch: `+70` risk points.
- Heartbeat rejected for contained agent: `+30` risk points.
- Expired or reused heartbeat challenge: `+25` risk points.
- Unknown heartbeat challenge or challenge response mismatch: `+60` risk points.
- Denied agent policy evaluation: `+20` risk points.
- Risk `>= 50` marks an active agent as `SUSPICIOUS`.
- Risk `>= 100` automatically quarantines the agent.
- Auto-quarantine is audited through `AGENT_AUTO_QUARANTINED`.
- Automatic containment also records `AGENT_CONTAINMENT_ENFORCED` with actions such as `QUARANTINE`, `REVOKE_TOKENS`, and `DENY_AGENT_POLICIES`.
- Admins can inspect the current risk state and the latest agent-related audit events through `GET /api/v1/agents/{id}/risk`.

## Compromise Confirmation

- Blackwall separates suspicion from confirmed compromise to reduce false positives.
- A first strong signal creates `AGENT_COMPROMISE_SUSPECTED` and requires confirmation steps in audit metadata.
- A first strong signal also opens an `agent_incident_case` with status `OPEN`.
- Confirmation can come from another strong signal, repeated policy denial, repeated challenge failure, or manual admin action.
- Once confirmed by risk accumulation, containment is immediate and token revocation is automatic.
- Admins can confirm compromise manually through `POST /api/v1/agents/{id}/confirm-compromise`.
- Admins can clear a false positive through `POST /api/v1/agents/{id}/clear-suspicion`; this returns a suspicious agent to `ACTIVE`, resets risk/trust, and keeps the incident as `FALSE_POSITIVE`.
- Admins can close a confirmed or false-positive investigation through `POST /api/v1/agents/{id}/resolve-incident`.

## Incident Cases

- Incident cases preserve the investigation state around a suspicious or compromised agent.
- Incident statuses are `OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, and `RESOLVED`.
- `OPEN` means the agent is suspicious and needs confirmation.
- `CONFIRMED` means compromise was validated and containment should be active.
- `FALSE_POSITIVE` means an operator reviewed the suspicion and cleared it without deleting evidence.
- `RESOLVED` means the investigation is closed after containment or false-positive handling.
- Incidents store reviewer, notes, and timestamps for opening, confirmation, and clearing.

## Agent Identity Roadmap

- Containment has priority over attribution: Blackwall blocks the agent first, then preserves evidence for investigation.
- The next identity layer is asymmetric agent signing.
- Each agent should register a public key.
- The agent should sign heartbeat challenges with its private key.
- Blackwall should verify the signature with the stored public key and record the key identity in audit metadata.
- This gives stronger attribution than shared secrets because the server does not need to store the private signing material.

## Agent Policy V1

- Human policies and agent policies are intentionally separated.
- Human policies use roles such as `ADMIN`, `OPERATOR`, and `VIEWER`.
- Agent policies target one specific AI agent by `agentId`.
- Agents evaluate their own permissions with an agent-scoped JWT.
- This is the first layer where Blackwall treats an AI as its own security principal rather than as a human user.
