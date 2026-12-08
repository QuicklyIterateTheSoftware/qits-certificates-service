-- A holder may hold more than one serial (qits-3258): the deployer fetches for every service it
-- redeploys, and a consumer that ignored a new certificate still holds its old one. One row per
-- holder and serial. A holder acknowledges a serial by a 304 for it; that drops its other rows.
alter table certificates_holder drop constraint certificates_holder_pkey;
alter table certificates_holder add primary key (holder, serial);
