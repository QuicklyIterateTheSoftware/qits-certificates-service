# qits-certificates-service

The platform's own **certificate authority** (epic qits-2524). Application `qits-certificates`, image
`qits/qits-certificates`, Java package `eu.wohlben.qits.certificates`, archetype SERVICE. Quarkus
native, served at `https://certificates.qits.<domain>/certificates` through the private edge (`exposure: private`, qits-2746: reached through the WireGuard tunnel or the qits-private overlay; every door still checks its caller).

It keeps the platform's trust anchors and signs short-lived leaf certificates for the platform
callers allowed to ask for one (qits-egress first). Other containers trust the anchors it publishes.

It also holds the platform's **public certificate** (qits-3257), the Let's Encrypt certificate the
edges serve. See "The public certificate".

## What it holds, and where

The CA's only store is the private volume `qits-certificates-ca`, mounted at `/work/ca`. The public
certificate (qits-3257) also uses a database; see "The public certificate". `docker/Dockerfile` creates that directory owned by uid 1001 with mode 0700, so a new
volume starts out the same. The volume has one writer, which is why the deployment is
`update_order: stop-first` with one replica.

### The volume

    /work/ca/                         0700, uid 1001 (docker/Dockerfile)
      anchors/                        0700
        <anchorId>/                   0700, one per anchor; the id is a UUID
          cert.pem                    0644, the self-signed CA certificate
          key.pem                     0600, the private key, PKCS#8 (deleted once RETIRED)
          state.json                  {"id","status","createdAt","activatesAt","retiresAt","notAfter","sha256"}
        .new-<anchorId>/              a new anchor being assembled; renamed into place whole

Every file is written to a temp file beside it and renamed into place, so a crash leaves the old
file or the new one. At startup every directory is read; one with a malformed `state.json`, a
certificate whose SHA-256 is not the state's, or a key that is missing or not the certificate's is
logged at ERROR and **ignored, never deleted**.

## Anchors

EC P-384, signed `SHA384withECDSA`, subject `CN=qits platform CA <QITS_ENVIRONMENT> <yyyy-MM>,
O=qits`, a 128-bit random serial, `basicConstraints` critical CA:true pathLen 0, `keyUsage` critical
keyCertSign + cRLSign, and a SubjectKeyIdentifier.

| Status | In the bundle | Signs leaves |
|---|---|---|
| PENDING | yes | no |
| ACTIVE | yes, first | yes (exactly one) |
| RETIRING | yes | no |
| RETIRED | no | no (`key.pem` deleted, `cert.pem` kept) |

### Rotation

`rotation/AnchorRotation` runs `control/Anchors.tick()` once at startup and then every 24 hours
(`@Scheduled(every = "24h")`):

Every tick reads the volume first, under the lock, and decides on what is on disk, never on what
is in memory (qits-3257 incident 2026-12-07: the scheduled tick fired on an executor thread before
the startup run had read the volume, saw nothing, and made a second ACTIVE anchor). Until the
volume has been read once, readiness says `the anchors are not loaded yet`, signers find no anchor,
and a rotation by hand is refused. A volume with two (or more) ACTIVE anchors is repaired by
the next tick, before anything else: the oldest (by `createdAt`, then id: the one that signs) stays
ACTIVE, and every other becomes RETIRING with `retiresAt = now + leaf validity + P1D`, with an ERROR
naming it and the one kept. A demoted anchor stays in the bundle for any leaf it signed but never
signs again, and is then RETIRED like any other, its `key.pem` deleted. Only its `state.json` is
rewritten, and no hand on the host is needed (qits-3446).

1. **First boot** (the anchors directory holds no entry at all, asked of the volume under the
   lock): one ACTIVE anchor is made at once. An entry that does not read (a corrupt or
   half-written anchor) is not an empty volume: the tick fails with an ERROR and makes nothing. (No ACTIVE anchor but a PENDING
   one, which only a crash mid-activation leaves, promotes the PENDING one.)
2. **Activation**: a PENDING anchor whose `activatesAt` has passed becomes ACTIVE; the previous
   ACTIVE one becomes RETIRING with `retiresAt = now + leaf validity + P1D`.
3. **Retirement**: a RETIRING anchor whose `retiresAt` has passed becomes RETIRED, and its
   `key.pem` is deleted.
4. **Renewal**: when the ACTIVE anchor's `notAfter` is less than `renew-before` away and no anchor
   is PENDING, a PENDING one is made with `activatesAt = now + overlap`.

`POST /certificates/api/anchors/rotate` starts step 4 by hand. A container picks the bundle up only
when it is created: the overlap is the window in which every new container learns the next anchor
before it signs anything.

### Configuration

| Key | Default |
|---|---|
| `qits.certificates.ca-dir` | `/work/ca` |
| `qits.certificates.environment` | `${QITS_ENVIRONMENT:dev}` |
| `qits.certificates.anchor.validity` | `P1826D` |
| `qits.certificates.anchor.overlap` | `P30D` |
| `qits.certificates.anchor.renew-before` | `P365D` |
| `qits.certificates.leaf.validity` | `P7D` |
| `qits.certificates.leaf.requesters` | `${QITS_ENVIRONMENT:dev}-qits-egress` (comma separated `sub`s) |
| `qits.certificates.workload.validity` | `P1D` (startup fails above `leaf.validity`) |
| `qits.certificates.domain` | `${QITS_DOMAIN:}` (blank refuses no platform host, logged once at WARN) |

## Crypto

Keys and signatures use the JDK's default provider (SunEC); `key.pem` is PKCS#8 written and read by
the JDK. Bouncy Castle's **bcpkix** (with bcprov beside it, both at the Quarkus BOM's version) builds
and parses the certificates: `JcaX509v3CertificateBuilder`, `PEMParser`, `JcaPEMWriter`. BC is
**not** registered as a JCA provider. Nothing holds a `SecureRandom` in a static field or in anything
initialised at build time: the native image refuses one in its image heap.

The known risk is Bouncy Castle in the native image. The first boot makes the first anchor in the
running process, and the readiness check `certificates-anchors` is DOWN until exactly one ACTIVE
anchor is loaded and its key reads back, so:

- `CertificatesBootstrapIT` asserts it against the packaged artifact (the binary under
  `./mvnw verify -Dnative`) and parses the bundle the door serves, and `LeafIssuanceIT` has the same
  process sign a CSR with the anchor's stored key end to end, as `WorkloadCertificateIT` does for a
  workload certificate;
- the deploy's health gate on `/certificates/q/health/ready` refuses a container without one.

## Doors

| Door | Roles | Answer |
|---|---|---|
| `GET /certificates/api/anchors` | `@PermitAll` | The PEM bundle (ACTIVE, then PENDING, then RETIRING) as `text/plain` (the default) or `application/x-pem-file`; with `Accept: application/json`, `{"version","anchors":[{"id","status","subject","serial","notBefore","notAfter","sha256","activatesAt","retiresAt"}]}`. `ETag: "<version>"`, the SHA-256 of the PEM bundle; `If-None-Match` answers 304. 503 while no anchor is loaded. |
| `POST /certificates/api/anchors/rotate` | `qits:admin` | 201 with the new PENDING anchor (the JSON shape above), 409 `{"error","anchorId"}` while one is PENDING. |
| `POST /certificates/api/leaves` | `qits:system`, plus the requester list | Body `{"csr":"<PKCS#10 PEM>"}`: 201 `{"certificate","chain","serial","notAfter","anchorId"}` (the chain is the leaf, then the ACTIVE anchor). 400 `{"error":"name refused","name"}` for a refused name, 400 `{"error":"<reason>"}` for any other CSR fault, 403 `{"error":"not a leaf requester"}`, 503 while no anchor is ACTIVE. See "Leaves" below. |
| `POST /certificates/api/workload-certificates` | `@Authenticated` (any platform bearer) | Body `{"csr":"<PKCS#10 PEM>"}`: 201 `{"certificate","chain","serial","notAfter","anchorId","principal"}`, a client certificate for the caller's own principal. 400 `{"error":"<reason>"}` for a CSR fault, 401 without a bearer, 403 `{"error":"<reason>"}` for a token that may not have one, 503 while no anchor is ACTIVE. See "Workload certificates" below. |

| `GET /certificates/api/public-certificate` | `qits:system` + principal `application:<app>`, 8443 only | The public certificate with its key (A1, qits-3257). See "The key listener and its APIs". |
| `GET /certificates/api/public-certificate/status` | `@Authenticated` | Its status and holders, never the key (A2). |

No answer, log line, health check or error body ever carries a `PRIVATE KEY` PEM block
(`NoPrivateKeyTest` calls every door on every path and scans bodies, headers and the log). The one
exception is A1's 200 body on 8443, which is that API's purpose.

Health is at `/certificates/q/health/{live,ready}`, and the API document at
`/certificates/q/openapi` (browsable at `/certificates/q/swagger-ui`).

    curl -s https://certificates.qits.<domain>/certificates/api/anchors \
      | openssl x509 -noout -subject -ext basicConstraints

## Leaves

`control/Leaves` signs, `control/LeafPolicy` decides:

- **Requester.** The door needs `qits:system`, and then the token's `sub` must be in
  `qits.certificates.leaf.requesters`. Anyone else gets 403 `{"error":"not a leaf requester"}`; a
  caller without `qits:system` gets the same 403, mapped on this door only so it is audited too.
- **CSR.** One PKCS#10 PEM (at most 16 KiB) whose signature verifies, over an EC P-256 key or an
  RSA key of at least 2048 bits. Its subject is ignored. Anything else is 400 with the reason.
- **Names.** The subjectAltName of the CSR's extensionRequest: only dNSName, 1 to 10 (duplicates
  folded), lower-cased, each a valid hostname. Refused with 400 `{"error":"name refused","name"}`: a
  wildcard, an IP address, `localhost` (and `*.localhost`), a single label, a name under
  `.internal` or `.local`, and `qits.<QITS_DOMAIN>` or anything under it.
- **The leaf.** Subject `CN=<first name>`; SAN the names; basicConstraints critical CA:false;
  keyUsage critical digitalSignature (+ keyEncipherment for RSA); extendedKeyUsage serverAuth;
  AuthorityKeyIdentifier the ACTIVE anchor's key id; a SubjectKeyIdentifier; `notBefore` now − 5
  min; `notAfter` = min(now + `leaf.validity`, the anchor's `notAfter`); a 128-bit random serial;
  `SHA384withECDSA` by the ACTIVE anchor's key, read from `key.pem` for each leaf.
- **Audit.** One INFO line on the logger `eu.wohlben.qits.certificates.audit` per decision, a
  value that does not apply being `-` and the reason last:

      certificates decision=ISSUED requester=dev-qits-egress names=api.example.org,www.example.org serial=<hex> anchor=<id> notAfter=2026-12-02T12:00:00Z reason=-
      certificates decision=REFUSED requester=dev-qits-ci names=- serial=- anchor=- notAfter=- reason=not a leaf requester

  The reasons are `not a leaf requester`, `not qits:system`, `name refused: <name> is <rule>`, the
  CSR's fault, `no anchor is ACTIVE`, `the ACTIVE anchor has expired`, `the ACTIVE anchor's key
  cannot be read` and `signing failed`. Every caller-supplied value is made printable first; the
  CSR itself is never logged.

## Workload certificates

Epic qits-2626, qits-2756. `api/WorkloadCertificatesResource` decides who, `control/WorkloadCertificates`
signs, `control/WorkloadCrypto` builds the certificate. The key is made in the workload and only its
CSR is sent.

- **Who.** The principal comes from the validated bearer alone, through qits-auth-core's
  `WorkloadPrincipal` (the grammar qits-egress keys its grants with): `application:<app>` for a
  service client `<env>-<app>` holding `qits:system` and `clients/<sub>`, else `agent:<agent>` (with
  its `project`), else `project:<project>`. Opaque `qits_tok_` callers arrive as the JWT the edge
  introspected them into. The CSR's subject and subjectAltNames are never read.
- **Refused with 403**, reason as the error: `an exchanged token` (`act`), `a person's token`
  (`credential_type`), `no workload principal` (it maps to `subject:`, or the identity is not a
  JWT), `a name unfit for a certificate` (a foreign environment's service client, whose `project`
  is `*`, for one).
- **CSR.** Checked like a leaf's (PKCS#10, at most 16 KiB, signature verifies, EC P-256 or RSA of
  at least 2048 bits); 400 with the reason otherwise.
- **The certificate.** Subject `CN=<kind>:<name>` (informational, cut at 64, never read); URI SAN
  `urn:qits:principal:<kind>:<name>`, plus `urn:qits:project:<id>` for an agent; an application also
  gets DNS SAN `<QITS_ENVIRONMENT>-<app>`, its wire alias. basicConstraints critical CA:false;
  keyUsage critical digitalSignature (+ keyEncipherment for RSA); EKU clientAuth, + serverAuth for an
  application. `notBefore` now − 5 min, `notAfter` = min(now + `workload.validity`, the anchor's
  `notAfter`). No revocation: deleting a token or rotating a client stops its renewals, so a
  principal's tail is at most one validity.
- **Audit.** The leaves' line with `kind=workload principal=<p>`, for every issue and refusal (the
  401 included); `names` are the URIs and DNS names the certificate carries, never the CSR's:

      certificates decision=ISSUED kind=workload requester=dev-qits-edge principal=application:qits-edge names=urn:qits:principal:application:qits-edge,dev-qits-edge serial=<hex> anchor=<id> notAfter=2026-11-26T12:00:00Z reason=-
      certificates decision=REFUSED kind=workload requester=<sub> principal=subject:<sub> names=- serial=- anchor=- notAfter=- reason=a person's token

## The public certificate

qits-3257 moves the ACME code out of qits-edge. The module `acme` holds it, unchanged except for
the package and one addition: every `_acme-challenge` TXT rrset it creates carries the Hetzner
label `qits-owner=qits-certificates` (qits-dns leaves such rrsets alone). The service side is the
package `publiccert`.

**Names.** `CertificateNames` as on the edge: the apex, `*.<domain>`, `*.<project>.<domain>` per
project, `*.<env>.<project>.<domain>` per project with environments, and
`QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES`. The projects come from `ProjectCreated`,
`ProjectChanged` and `ProjectDeleted` (local DTO, replay from the epoch) into
`certificates_project`. The project `qits` is always included. A reconcile runs 30 s after
startup, every 12 h, and 30 s after a project is created; that debounce is the limit on reconciles
from project events.

**Past 100 names (a deliberate change from qits-edge).** Let's Encrypt takes at most 100 names.
The edge dropped whole projects from the end of the slugs' sorted order, so a new project named
`aaa` could push an older project, or `qits`, off the certificate. Here the apex, `*.<domain>`,
the additional names and the project `qits` are always kept. The other projects are kept oldest
first, by the earliest event that named them (`first_seen_at`), as a prefix: once one does not fit,
every newer one is dropped too. A new project can therefore never push out an existing one. While
anything is dropped, each reconcile logs an ERROR naming the dropped projects and their names. The
SAN list is still written in sorted order.

**Follower mode, the default** (`qits.certificates.acme.writer=false`). The service orders nothing
in production. Each minute it imports the edges' certificate and production account key from the
read-only volume `qits-edge-letsencrypt` (`/work/edge-letsencrypt`), when the serial differs and
it is not older, and serves it. Each reconcile logs `follower mode: would order: yes|no`. Its one
order is the **staging proof**: when `public/staging` does not carry the desired names, one order
from the Let's Encrypt staging directory, with its own staging account. That certificate is never
served.

An import is compared with the Let's Encrypt certificate held, never with the temporary one, so it
always replaces the temporary one. Two kinds of file on the volume are never imported: a
self-signed placeholder (the bootstrap writes one so an edge can start) and a platform-CA
certificate.

**Writer mode** (cutover C2: `writer=true` and `mode=production`, set together as the settings
`QITS_CERTIFICATES_ACME_WRITER=true` and `QITS_CERTIFICATES_ACME_MODE=production`). Orders from
`mode`'s directory when the Let's Encrypt certificate is missing, lacks a name, expires within 30
days, or is a staging certificate in production mode. The temporary certificate never counts: a
writer that holds only that one orders. `writer=true` alone orders from staging and SERVES the
staging certificate, which nothing trusts, so never set it alone on the live platform. A production
order without `writer=true` is refused in code (`LetsEncryptOrders`).

A writer imports nothing, but it keeps reading the edges' volume once a minute. Since edge release
2 the private edge fetches A1 and copies a newer certificate onto that volume, so the volume moving
to the serial this service serves is expected and only logged at INFO. A change to any other
certificate means an edge still orders, and two writers order the same names (Let's Encrypt allows
5 duplicates a week): each such change logs an ERROR, `writer mode: the edges' volume changed to
...`.

At the switch the writer keeps the imported certificate (it is already in the production store,
which is the writer's served store) and orders only when the follower would have: its log line
`follower mode: would order: no` before the switch means no order after it (`WriterCutoverTest`). This is the check the refinement asks for in the release after C2; F4.2 removes the
mount and the check.

### The temporary certificate (owner direction 2026-12-07)

Until a Let's Encrypt certificate is held, the service serves a **temporary certificate** for the
same desired names, signed by the platform CA it runs (`publiccert/TemporaryCertificate`). A1 then
never answers "none": a deployer can always hand a certificate to a service with `tls: wildcard`,
and a cold boot needs no edge to order first.

- **Marked.** A1, A2 and E1 carry `temporary: true`; A1's `issuer` is the anchor's subject,
  `CN=qits platform CA <env> <yyyy-MM>,O=qits`. The service tells it apart by that issuer, so the
  database needs no new column and an older image still reads every row.
- **Stored apart.** `<public-dir>/temporary/{versions/<gen>,current}`, never the store of the Let's
  Encrypt certificate. The renewal decision reads only the Let's Encrypt one.
- **Made** when none is held, a desired name is missing, or it is past two thirds of its life
  (`qits.certificates.temporary.validity`, 14 days, so a new one every 9 to 10 days). Asked at
  startup (after the first anchor, and in follower mode after one import, so a service that can
  take the edges' certificate never serves a temporary one), every hour, on each reconcile while one
  is in use, and by A1 when nothing is held. A1 answers 503 only when none can be made: no ACTIVE
  anchor, or no domain.
- **The swap.** When a Let's Encrypt certificate arrives (an import or an order), it is served at
  once and the temporary one never again. The log says `the temporary certificate <s> (platform CA)
  is replaced by the Let's Encrypt certificate <t>`. E1 is published as for any new serial, and its
  `previousSerial`, `addedNames` and `removedNames` compare with the previous **Let's Encrypt**
  serial, skipping temporary ones. So the first Let's Encrypt certificate has `previousSerial`
  null and every name as added, and a holder of the temporary one compares it with no names and
  takes it. At the swap, E2 is also published at once for every holder of a temporary serial.

**What holders do at the swap**, as their code is today:

- `certificate_reload: restart` (the deployer's `CertificateRollout`): E1 redeploys every such
  service whose served name the new certificate covers, because its held names count as none
  (`previousSerial` is not its serial). E2 for the temporary serial redeploys them again, deduped
  per service and serial.
- `certificate_reload: memory` with the Go `tlscert` library: its E1 rule compares with the names
  it holds, which the temporary certificate already covers, so E1 alone does not move it. E2 does:
  it refreshes when `serial` is its own and `currentSerial` differs. The Java client (qits-3258
  G1.1) must follow the same E2 rule. A follow-up makes both take any E1 while they hold a
  temporary certificate.

**Who does NOT accept the temporary certificate.** Every platform service and the qits CLI trust
the platform anchors (qits-trust-core, the Go `trust` package), so they accept it. These do not:

- browsers and phones;
- git and docker clients outside the platform;
- the node's own dockerd, when it pulls from `registry.qits.<domain>`. A cold boot must therefore
  not pull an image by that name before the Let's Encrypt certificate is there, or the bootstrap
  must give dockerd the platform CA anchor for that host (`/etc/docker/certs.d/<host>/ca.crt`).

| Key | Default | |
|---|---|---|
| `qits.certificates.temporary.enabled` | `true` | false: A1 answers 503 while no Let's Encrypt certificate is held, as before |
| `qits.certificates.temporary.validity` | `P14D` | never past the ACTIVE anchor |
| `qits.certificates.temporary.at-start` | `true` | off in the suite |

**One order at a time.** The row `certificate` in `certificates_acme_lease`, held for 30 minutes,
with the decision read again under it.

**DNS-01.** Through qits-egress, `http://<env>-qits-egress:8081/hetzner/v1/`, with this service's
own `qits` bearer (grant: `.config/qits/egress.yml`, route `hetzner`). Not 8082: qits-egress gets
its 8082 certificate from this service. The ACME directory is called directly.

**Store.**

    /work/ca/public/
      production/{versions/<gen>/lets-encrypt.{crt,key}, current -> versions/<gen>}
      staging/   (the staging proof, never served)
      acme/production/account.key   (imported from the edges)
      acme/staging/account.key      (the staging proof's own account)

**Database** (`postgresql:db`, datasource `certificates`, Flyway `db/certificates/migration`):
`certificates_project`, `certificates_acme_lease`, `certificates_public_serial` (every served
serial, once). `postgresql:eventstream` is the event bus's outbox and claims.

| Key | Default | |
|---|---|---|
| `qits.certificates.acme.writer` | `false` | follower mode |
| `qits.certificates.acme.mode` | `staging` | `off`, `staging`, `production`: what a writer orders from |
| `qits.certificates.acme.staging-proof` | `true` | the follower's staging order |
| `qits.certificates.acme.import-dir` | `/work/edge-letsencrypt` | the edges' volume |
| `qits.certificates.acme.public-dir` | `/work/ca/public` | |
| `qits.certificates.acme.additional-names` | none | `QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES` |
| `qits.certificates.acme.environments` | `${QITS_ENVIRONMENT:dev}` | |
| `qits.certificates.acme.hetzner-api-url` | `http://${QITS_ENVIRONMENT:dev}-qits-egress:8081/hetzner/v1/` | |
| `qits.certificates.acme.hetzner-token-file` | none | direct calls only (a seed start) |
| `qits.certificates.acme.email` | `hostmaster@<domain>` | for a new account |
| `qits.certificates.acme.export-dir` | none | a cold boot only: where the served pair is written |

**A cold boot** (qits-3273). The bootstrap starts this service in its seed stack as the writer
(`writer=true`, `mode=production`), on an empty store. Two settings exist only for that start:

- `hetzner-token-file` and `hetzner-api-url=https://api.hetzner.cloud/v1/`: DNS-01 calls Hetzner
  directly with the operator's token, because qits-egress does not run yet.
- `export-dir`: the served pair is written to `<dir>/current/tls.{crt,key}`
  (`publiccert/SeedExport`), with `current` switched in one rename. The seed registry reads it and
  serves `registry.qits.<domain>` with it. It holds the temporary certificate at once and the
  Let's Encrypt one when the first order lands.

The deployed service sets neither: it calls Hetzner through qits-egress and hands its certificate
out through A1.

Bouncy Castle is registered as a JCA provider (`quarkus.security.security-providers=BC`), because
acme4j asks for it by name. It is added after the JDK's providers, so the CA's keys and signatures
stay SunEC's.

### The key listener and its APIs (qits-3257)

The service listens on **8443 with TLS** beside plain 8080. Its server certificate is a platform-CA
leaf it issues to itself for its wire alias `<env>-qits-certificates`
(`tls/OwnServerCertificate`), so a consumer verifies it with the anchors from `GET
/certificates/api/anchors`. The key stays in memory. A new leaf is issued at startup, whenever none
is held, and after two thirds of its life, without a restart.

| API | Path | Ports | Caller |
|---|---|---|---|
| A1 | `GET /certificates/api/public-certificate` | 8443 only (8080 and 443: 404, before auth) | `qits:system` and the workload principal `application:<app>` |
| A2 | `GET /certificates/api/public-certificate/status` | 8080 and 8443 | any authenticated caller |

**A1** answers the certificate with its key: `{kind, serial, names, notBefore, notAfter, issuer,
staging, certificate, chain, key, temporary}` (key PKCS#8 PEM), `ETag: "<serial>"`, `Cache-Control:
no-store`. `If-None-Match: "<serial>"` gets 304. While no Let's Encrypt certificate is held it
answers the temporary one (`temporary: true`). 503 `{"error":"no certificate yet"}` only when none
is held and no temporary one can be made. An
exchanged token, a person, an agent or a project gets 403. Every answer writes one audit line,
`certificates decision=SERVED|NOT_MODIFIED|REFUSED kind=public principal=<p> serial=<s>`, never the
key. Every answer records the caller as a **holder** (`certificates_holder`, one row per holder and
serial). `If-None-Match` naming the current serial alone is the acknowledgement: the caller holds
that one, and its other rows go. Any other answer adds the served serial and keeps every serial
`If-None-Match` named (those this service served),
because a consumer may ignore a new certificate (the SAN rule), and the deployer fetches for many
services under one principal and never acknowledges.

**Serial text.** Every serial this service writes (A1's `serial` and `ETag`, A2, holders,
`CertificateIssued`, `CertificateExpiring`, the audit lines) has one canonical form: the lower-case
hex of the serial's unsigned big-endian bytes, with no leading zero digits (`control/Serials`). A
consumer must derive a serial from a certificate the same way: Java `serialNumber.toString(16)`, Go
`strings.ToLower(cert.SerialNumber.Text(16))`. Never take it from tool output: openssl prints the
DER bytes, so `623f14e6…` shows as `0623F14E…`. `If-None-Match` is the one input that accepts other
spellings: case, leading zeros, `W/` and a list of tags do not matter.

**A2** answers `{serial, names, notBefore, notAfter, staging, mode, holders[{holder, serial,
seenAt}], temporary}`, never the key.

**E1 `CertificateIssued`** is published once per new serial, in both modes: `{kind, serial,
previousSerial, names, addedNames, removedNames, notBefore, notAfter, staging, source, temporary}`
with source `IMPORTED` or `ORDERED` (ORDERED also for the temporary certificate, which this
service makes). `previousSerial` and the name lists compare with the previous Let's Encrypt serial. It goes through the bus (inline, else the outbox). A serial recorded but not
announced, after a crash, is announced at the next start.

**E2 `CertificateExpiring`** (qits-3258): a daily pass at 06:00 (`publiccert/ExpiringHolders`)
publishes `{kind, holder, serial, notAfter, currentSerial}` for each holder whose serial is not the
current one, from seven days before that serial's `notAfter` until the holder acknowledges a
newer serial (a 304 for it) or the serial expires. The daily repeat covers a lost event. A temporary serial is warned at
once, not from seven days before its `notAfter`. When the current certificate itself expires within
seven days, the pass logs an ERROR: no newer serial exists. While the temporary one is current it
logs a WARN instead.

`NoPrivateKeyTest` has one narrow exemption: the body of A1's 200 on 8443 to an application, the
temporary certificate's included. Its
headers, every log line, and A1 on 8080 or for any other caller are still scanned.

### Direct ingress (qits-3260)

`tls: wildcard` in `.config/qits/deployments.yml`: the deployer hands the service the platform
certificate (`QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE`, `QITS_SERVED_HOSTS`), and
`qits-ingress-core` does what the edges did. This service is the one whose TLS port is taken: 8443
is the key listener above, with its own platform-CA certificate, and its one caller, the deployer,
dials `https://<env>-qits-certificates:8443`. Quarkus has one TLS port, so the platform certificate
gets a listener of the library's own (`qits.ingress.tls.separate-listener=true`).

| Port | Before | With `tls: wildcard` |
| --- | --- | --- |
| 8080 | plain; the edges and the trust pollers | unchanged, plus the gate |
| 8443 | TLS, own platform-CA certificate; the deployer's A1 fetch | unchanged (same certificate, no 421), plus the gate |
| 443 | none | TLS with the platform certificate, the library's separate listener, same router; 421 for a name not in `QITS_SERVED_HOSTS`; A1 answers 404 |

**The gate** holds on all three ports. It accepts what the edge accepted (`Bearer <JWT>`,
`qits_tok_` as Bearer or Basic, `Basic oauth2:<JWT>`, `Basic <client id>:<secret>`) and hands on
`Authorization: Bearer <JWT>`, which the oidc tenant and `@RolesAllowed` read as before. Open
without a credential: health (`/certificates/q/health/*`, the deployer's probe) and `GET
/certificates/api/anchors` (`qits.ingress.anonymous-paths`), which the trust pollers read with no
credential on the wire alias's 8080. No docker realm, no session paths. CORS is on for pages under
the domain.

**At its own deploy** the deployer asks this service for the pair. When it cannot answer (a cold
boot, or the stop-first restart), the deployer mounts the edges' volume `qits-edge-letsencrypt` at
`/run/qits/tls` and takes the pair from there, so the service deploys with `tls: wildcard` while it
is down. `certificate_reload: restart`: a new certificate redeploys the service, stop-first, so a
few seconds without the key listener; the deployer falls back to the volume for anything it
deploys in them.

**The cutover** (qits-3289) is `ingress: direct` beside `tls: wildcard`: qits-dns answers
`certificates.qits.<domain>` with this service's VIP, and callers reach 443 there. Nothing changes
inside the service, and the deployer's A1 fetch by the alias on 8443 is not affected.

**Off without a release:** `QITS_INGRESS_TLS_ENABLED=false` (`qits deployments settings set`,
applied on the next deploy) keeps the certificate and turns all of it off: no 443, no gate.

**Tests.** `ingress/DirectIngressTest` hands the deployer's variables over at run time and checks
the gate against `MockIdp`: the deployer's A1 fetch on 8443 by the alias, A1 refused on 443 and
8080, the anchors open everywhere, 421 on 443 only, the two certificates apart.
`ingress/NativeConfigResolutionTest` resolves the configuration as the native image does
(`application.properties` as "Runtime Values" at ordinal 0): 8443 and `qits-certificates-server`
stay the service's, and the gate and CORS come from the library.

## Contracts

The provider golden masters under `golden-masters/` (published as
`eu.wohlben.qits:qits-certificates-golden-masters`) are recorded by
`contracts/GoldenMasterRecordingTest` in eight states, all staged from the fixed fixture anchors in
`service/src/test/resources/fixtures/` with the clock pinned, so they re-record byte for byte:
`one ACTIVE anchor` and `one ACTIVE and one PENDING anchor` for the anchors doors, and `leaf
issued`, `leaf name refused` and `not a leaf requester` for `issueLeaf`, and `workload certificate issued`
(qits-edge's service token), `workload certificate refused` (a person's token) and `workload csr
refused` for `issueWorkloadCertificate`. The leaf and workload states send a
fixed fixture CSR (`fixtures/csr/`) as the requester or as a `qits:system` service that is not one,
and pin the leaf's randomness (`support/TestEntropy`), so the issued leaf, serial and signature
included, is the same bytes on every run. `ConsumerPactVerificationTest` verifies the
consumers' pacts against the same states (none pinned yet: qits-2632's trust-anchors client is the
first).

The public certificate's states (qits-3257) are the Go `tlscert` consumer's names: `a public
certificate is held` (200, and A2), `a holder of the current public certificate` (304 with
`If-None-Match: "{serial}"`), `no public certificate yet` (503, and A2: nothing held and no ACTIVE
anchor, so no temporary one either), `a temporary public certificate is held` (200 with `temporary:
true`, qits-3257) and `an agent asks for the public certificate` (403). Each hands back the params `authorization` (the whole header value to
send) and `serial`. They serve the committed fixture certificate (`fixtures/public-certificate/`),
and A1 is recorded on the 8443 listener. Its `certificate`, `chain`, `key` and `issuer` are frozen to
tokens, so no key is published. A pact interaction for A1 is verified against 8443 too.

The payloads of the events (E1 `CertificateIssued`, E2 `CertificateExpiring`) are golden masters in
`docs/events/<signature>.json`, written by `contracts/EventGoldenMasterTest`.

## Build

    ./mvnw verify            # domain, acme, service, the packaged story included
    ./mvnw verify -Dnative   # the same story against the native binary (needs GraalVM 25)

A clone of this repository builds alone. The qits-* jars come from the platform Maven repository
(`<repositories>` in the root pom).
