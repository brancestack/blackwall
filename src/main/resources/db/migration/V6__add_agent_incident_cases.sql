create table agent_incident_cases (
    id uuid not null,
    agent_id uuid not null,
    status varchar(40) not null,
    reason varchar(240) not null,
    reviewer varchar(160),
    notes text,
    opened_at timestamp with time zone not null,
    confirmed_at timestamp with time zone,
    cleared_at timestamp with time zone,
    resolved_at timestamp with time zone,
    primary key (id),
    constraint fk_agent_incident_cases_agent foreign key (agent_id) references agents (id)
);
