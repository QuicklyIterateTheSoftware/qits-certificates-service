-- Who holds which public certificate (qits-3257): one row per holder, the serial it fetched last.
-- A holder is the fetching principal, `application:<app>`. CertificateExpiring (qits-3258) is
-- published for each holder whose serial is not the current one.
create table certificates_holder (
    holder  varchar(255) primary key,
    serial  varchar(64)  not null,
    seen_at timestamptz  not null
);
