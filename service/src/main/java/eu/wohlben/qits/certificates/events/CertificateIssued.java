package eu.wohlben.qits.certificates.events;

import eu.wohlben.qits.eventstream.QitsEvent;
import io.quarkus.runtime.annotations.RegisterForReflection;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A new public certificate serial is served (qits-3257, contract E1). Published once per serial,
 * ordered ({@code source} ORDERED) or taken from the edges' old volume (IMPORTED), through the
 * outbox.
 *
 * <p>Payload: {@code kind} ("public"), {@code serial}, {@code previousSerial} (null for the first),
 * {@code names}, {@code addedNames} and {@code removedNames} against the previous serial, {@code
 * notBefore}, {@code notAfter}, {@code staging}, {@code source}, {@code temporary}. {@code eventId}
 * and {@code occurredAt} travel on the envelope. Never the key.
 *
 * <p>{@code temporary} (added, qits-3257 owner design 2026-12-07): true for the platform-CA
 * certificate served until a Let's Encrypt one exists; its {@code source} is ORDERED (this service
 * made it). {@code previousSerial}, {@code addedNames} and {@code removedNames} compare with the
 * previous Let's Encrypt serial and skip temporary ones, so a holder of the temporary certificate
 * compares the first Let's Encrypt one with no names and takes it.
 */
@RegisterForReflection
public record CertificateIssued(
    UUID eventId,
    String kind,
    String serial,
    String previousSerial,
    List<String> names,
    List<String> addedNames,
    List<String> removedNames,
    Instant notBefore,
    Instant notAfter,
    boolean staging,
    String source,
    Instant occurredAt,
    boolean temporary)
    implements QitsEvent {}
