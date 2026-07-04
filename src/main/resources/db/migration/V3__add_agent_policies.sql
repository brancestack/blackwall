create table agent_policies (
    id uuid not null,
    name varchar(120) not null,
    agent_id uuid not null,
    resource varchar(120) not null,
    action varchar(80) not null,
    effect varchar(20) not null,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint fk_agent_policies_agent foreign key (agent_id) references agents(id),
    constraint uk_agent_policy_agent_resource_action unique (agent_id, resource, action)
);
