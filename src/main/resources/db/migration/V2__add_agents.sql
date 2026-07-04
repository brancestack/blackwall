create table agents (
    id uuid not null,
    code varchar(120) not null,
    name varchar(120) not null,
    owner_email varchar(120) not null,
    fingerprint_hash varchar(128) not null,
    client_secret_hash varchar(255) not null,
    agent_version varchar(80),
    environment varchar(80),
    status varchar(40) not null,
    trust_score integer not null,
    risk_score integer not null,
    last_heartbeat_at timestamp with time zone,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint uk_agents_code unique (code)
);
