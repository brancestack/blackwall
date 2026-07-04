create table agent_challenges (
    id uuid not null,
    agent_id uuid not null,
    challenge_hash varchar(128) not null,
    expires_at timestamp with time zone not null,
    used_at timestamp with time zone,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint fk_agent_challenges_agent foreign key (agent_id) references agents (id)
);
