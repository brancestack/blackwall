create table users (
    id uuid not null,
    name varchar(120) not null,
    email varchar(160) not null,
    password_hash varchar(255) not null,
    role varchar(40) not null,
    status varchar(40) not null,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint uk_users_email unique (email)
);

create table policies (
    id uuid not null,
    name varchar(120) not null,
    role varchar(40) not null,
    resource varchar(120) not null,
    action varchar(80) not null,
    effect varchar(20) not null,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint uk_policy_role_resource_action unique (role, resource, action)
);

create table audit_events (
    id uuid not null,
    type varchar(80) not null,
    actor varchar(160) not null,
    resource varchar(120) not null,
    action varchar(80) not null,
    metadata text not null,
    previous_hash varchar(128) not null,
    event_hash varchar(128) not null,
    created_at timestamp with time zone not null,
    primary key (id),
    constraint uk_audit_events_event_hash unique (event_hash)
);
