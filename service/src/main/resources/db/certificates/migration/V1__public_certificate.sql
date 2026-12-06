-- The public certificate (qits-3257): the project projection its names come from, the lease that
-- keeps to one ACME order at a time, and every serial this service has served.

-- One row per project slug ever announced by qits-projects. A slug is a label in two name tiers.
-- `present` false is a tombstone; the newest frame (occurred_at, then event_id) wins.
create table certificates_project (
    slug                  varchar(63)  primary key,
    project_id            varchar(255) not null,
    present               boolean      not null,
    supports_environments boolean      not null default true,
    event_id              varchar(255) not null,
    occurred_at           timestamptz  not null
);

-- One ACME order at a time across this application's tasks: the row 'certificate', held until
-- expires_at or until its owner deletes it.
create table certificates_acme_lease (
    lease_name text        primary key,
    owner_id   text        not null,
    expires_at timestamptz not null
);

-- Every public certificate this service served, once per serial. `announced` turns true once its
-- CertificateIssued is published (or handed to the outbox).
create table certificates_public_serial (
    serial      varchar(64) primary key,
    names       text        not null,
    not_before  timestamptz not null,
    not_after   timestamptz not null,
    issuer      text        not null,
    staging     boolean     not null,
    source      varchar(16) not null,
    recorded_at timestamptz not null,
    announced   boolean     not null default false
);
