-- The keep order for the 100-name cap (qits-3257): projects are kept oldest first, by the earliest
-- event that named them, so a new project never pushes an older one off the certificate.
alter table certificates_project add column first_seen_at timestamptz;
update certificates_project set first_seen_at = occurred_at;
alter table certificates_project alter column first_seen_at set not null;
