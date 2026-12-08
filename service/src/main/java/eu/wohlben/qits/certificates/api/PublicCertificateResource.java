package eu.wohlben.qits.certificates.api;

import eu.wohlben.qits.auth.MachineIdentity;
import eu.wohlben.qits.auth.WorkloadPrincipal;
import eu.wohlben.qits.certificates.api.AnchorsWire.ErrorBody;
import eu.wohlben.qits.certificates.api.PublicCertificateWire.HolderDto;
import eu.wohlben.qits.certificates.api.PublicCertificateWire.PublicCertificateDto;
import eu.wohlben.qits.certificates.api.PublicCertificateWire.PublicCertificateStatusDto;
import eu.wohlben.qits.certificates.control.Leaves;
import eu.wohlben.qits.certificates.control.LeafPolicy;
import eu.wohlben.qits.certificates.control.Serials;
import eu.wohlben.qits.certificates.publiccert.AcmeSettings;
import eu.wohlben.qits.certificates.publiccert.Holders;
import eu.wohlben.qits.certificates.publiccert.PublicCertificate;
import eu.wohlben.qits.certificates.publiccert.PublicCertificates;
import eu.wohlben.qits.certificates.publiccert.PublicSerials;
import io.quarkus.security.Authenticated;
import io.quarkus.security.UnauthorizedException;
import io.quarkus.security.identity.SecurityIdentity;
import io.vertx.core.http.HttpServerRequest;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.jwt.JsonWebToken;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.media.Content;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.jboss.logging.Logger;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;

/**
 * The public certificate (qits-3257): A1, the certificate WITH its key, for the services that
 * terminate TLS for public names, and A2, its status.
 *
 * <p><b>A1 is served only on the 8443 TLS listener</b> (tls/KeyListenerOnly answers 404 on 8080),
 * and only to a bearer with {@code qits:system} whose principal is {@code application:<app>}: not
 * an exchanged token, a person, an agent or a project. Every answer of A1 writes one audit line
 * (never the key). {@code If-None-Match} naming the current serial alone acknowledges it: the
 * caller is recorded as holding that one only. Any other answer adds the served serial and keeps
 * those {@code If-None-Match} named, as the caller may ignore a new one (qits-3258).
 *
 * <p>While no Let's Encrypt certificate is held, A1 serves the TEMPORARY one (platform CA, {@code
 * temporary: true}), made on the spot if need be. 503 remains only for when none can be made.
 */
@Path("/public-certificate")
public class PublicCertificateResource {

  private static final Logger AUDIT = Logger.getLogger(Leaves.AUDIT_LOGGER);

  @Inject PublicCertificates certificates;

  @Inject Holders holders;

  @Inject PublicSerials serials;

  @Inject eu.wohlben.qits.certificates.publiccert.TemporaryCertificate temporary;

  @Inject AcmeSettings settings;

  @Inject SecurityIdentity identity;

  @Context HttpServerRequest request;

  @ConfigProperty(name = "qits.certificates.environment")
  String environment;

  @GET
  @Authenticated
  @Produces(MediaType.APPLICATION_JSON)
  @Operation(
      operationId = "getPublicCertificate",
      summary =
          "The public certificate with its key; on the 8443 TLS listener only, for an application's"
              + " qits:system bearer")
  @APIResponse(
      responseCode = "200",
      description = "The certificate, its chain and its key. ETag is the quoted serial.",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = PublicCertificateDto.class)))
  @APIResponse(
      responseCode = "304",
      description =
          "If-None-Match names the current serial (case and leading zeros of the hex do not"
              + " matter)")
  @APIResponse(
      responseCode = "401",
      description = "No bearer",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = ErrorBody.class)))
  @APIResponse(
      responseCode = "403",
      description = "Not an application's qits:system bearer; error names why",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = ErrorBody.class)))
  @APIResponse(
      responseCode = "404",
      description = "Asked on plain HTTP (8080) rather than the 8443 TLS listener",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = ErrorBody.class)))
  @APIResponse(
      responseCode = "503",
      description =
          "No public certificate is held and no temporary one can be made (no ACTIVE anchor, or no"
              + " domain)",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = ErrorBody.class)))
  public Response getPublicCertificate(@HeaderParam("If-None-Match") String ifNoneMatch) {
    if (request != null && !request.isSSL()) {
      // KeyListenerOnly answers first; this is the second lock on the same door.
      return error(Response.Status.NOT_FOUND, "not found");
    }
    String principal = principal();
    String refusal = refusal(principal);
    if (refusal != null) {
      audit("REFUSED", principal, null, refusal);
      return error(Response.Status.FORBIDDEN, refusal);
    }
    Optional<PublicCertificate> held = certificates.current();
    if (held.isEmpty()) {
      // Never "none" while a temporary certificate can be made (an ACTIVE anchor and a domain).
      held = temporary.ensureSafely();
    }
    if (held.isEmpty()) {
      audit("REFUSED", principal, null, "no certificate yet");
      return error(Response.Status.SERVICE_UNAVAILABLE, "no certificate yet");
    }
    PublicCertificate current = held.get();
    String etag = "\"" + current.serial() + "\"";
    if (matches(ifNoneMatch, current.serial())) {
      recordHolder(principal, current.serial(), ifNoneMatch, true);
      audit("NOT_MODIFIED", principal, current.serial(), null);
      return Response.notModified().header("ETag", etag).header("Cache-Control", "no-store").build();
    }
    // Served is not taken: the caller may ignore it (the SAN rule), so the serial it asked with
    // stays recorded until it acknowledges a newer one.
    recordHolder(principal, current.serial(), ifNoneMatch, false);
    audit("SERVED", principal, current.serial(), null);
    return Response.ok(PublicCertificateDto.of(current))
        .header("ETag", etag)
        .header("Cache-Control", "no-store")
        .build();
  }

  @GET
  @Path("/status")
  @Authenticated
  @Produces(MediaType.APPLICATION_JSON)
  @Operation(
      operationId = "getPublicCertificateStatus",
      summary = "The public certificate's serial, names, validity, mode and holders; never the key")
  @APIResponse(
      responseCode = "200",
      description = "The status",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = PublicCertificateStatusDto.class)))
  @APIResponse(
      responseCode = "401",
      description = "No bearer",
      content =
          @Content(
              mediaType = MediaType.APPLICATION_JSON,
              schema = @Schema(implementation = ErrorBody.class)))
  public PublicCertificateStatusDto getPublicCertificateStatus() {
    PublicCertificate held = certificates.current().orElse(null);
    return new PublicCertificateStatusDto(
        held == null ? null : held.serial(),
        held == null ? null : held.names(),
        held == null ? null : held.notBefore(),
        held == null ? null : held.notAfter(),
        held == null ? null : held.staging(),
        settings.writer() ? "writer" : "follower",
        holders.all().stream().map(HolderDto::of).toList(),
        held == null ? null : held.temporary());
  }

  /**
   * Whether {@code If-None-Match} names {@code serial}: any of its entity tags, weak or strong,
   * quoted or not, whatever the case or leading zeros of the hex ({@link Serials}).
   */
  static boolean matches(String ifNoneMatch, String serial) {
    if (ifNoneMatch == null) {
      return false;
    }
    for (String tag : ifNoneMatch.split(",")) {
      String value = tag.strip();
      if (value.startsWith("W/")) {
        value = value.substring(2);
      }
      if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
        value = value.substring(1, value.length() - 1);
      }
      if (Serials.same(value, serial)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The serials {@code If-None-Match} names that this service served, canonical and in order.
   * Junk and unknown serials are left out.
   */
  private List<String> namedSerials(String ifNoneMatch) {
    if (ifNoneMatch == null) {
      return List.of();
    }
    List<String> named = new ArrayList<>();
    for (String tag : ifNoneMatch.split(",")) {
      String value = tag.strip();
      if (value.startsWith("W/")) {
        value = value.substring(2);
      }
      if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
        value = value.substring(1, value.length() - 1);
      }
      Serials.parse(value)
          .filter(serial -> !named.contains(serial))
          .filter(serial -> serials.find(serial).isPresent())
          .ifPresent(named::add);
    }
    return named;
  }

  /**
   * Records what the caller holds. {@code If-None-Match} naming the current serial alone is the
   * acknowledgement: the caller holds that one only. Otherwise the served serial and every serial it
   * named are kept, as it may hold any of them (a client sends a serial it ignored as a second tag).
   */
  private void recordHolder(String principal, String current, String ifNoneMatch, boolean notModified) {
    List<String> named = namedSerials(ifNoneMatch);
    if (notModified && named.equals(List.of(current))) {
      holders.record(principal, current);
      return;
    }
    holders.served(principal, current);
    for (String serial : named) {
      holders.served(principal, serial);
    }
  }

  /** The caller's workload principal, {@code application:<app>} for a service. */
  private String principal() {
    if (identity.getPrincipal() instanceof JsonWebToken token) {
      return WorkloadPrincipal.fromToken(token, environment).toString();
    }
    return MachineIdentity.claim(identity, "sub")
        .map(sub -> WorkloadPrincipal.SUBJECT + ":" + sub)
        .orElse("-");
  }

  /** Why this caller may not have the key, or null. */
  private String refusal(String principal) {
    if (!identity.hasRole(Roles.SYSTEM)) {
      return "the certificate with its key needs " + Roles.SYSTEM;
    }
    if (!(identity.getPrincipal() instanceof JsonWebToken token)) {
      return "no workload principal";
    }
    String refused = WorkloadPrincipal.issuanceRefusal(token, environment);
    if (refused != null) {
      return refused;
    }
    if (!principal.startsWith(WorkloadPrincipal.APPLICATION + ":")) {
      return "only an application may hold the public certificate's key";
    }
    return null;
  }

  private static void audit(String decision, String principal, String serial, String reason) {
    AUDIT.infof(
        "certificates decision=%s kind=public principal=%s serial=%s%s",
        decision,
        LeafPolicy.printable(principal),
        serial == null ? "-" : serial,
        reason == null ? "" : " reason=" + LeafPolicy.printable(reason));
  }

  private static Response error(Response.Status status, String message) {
    return Response.status(status)
        .type(MediaType.APPLICATION_JSON)
        .header("Cache-Control", "no-store")
        .entity(new ErrorBody(message))
        .build();
  }

  @ServerExceptionMapper
  public Response unauthorized(UnauthorizedException denied) {
    return Response.status(Response.Status.UNAUTHORIZED)
        .header("WWW-Authenticate", "Bearer")
        .type(MediaType.APPLICATION_JSON)
        .entity(new ErrorBody("a bearer token is required"))
        .build();
  }
}
