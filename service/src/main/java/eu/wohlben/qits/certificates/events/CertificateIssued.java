package eu.wohlben.qits.certificates.events;

import eu.wohlben.qits.eventstream.QitsEvent;
import io.quarkus.runtime.annotations.RegisterForReflection;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A new public certificate serial is served (qits-3257, contract E1). Published once per serial,
 * in follower mode ({@code source} IMPORTED) and in writer mode (ORDERED), through the outbox.
 *
 * <p>Payload: {@code kind} ("public"), {@code serial}, {@code previousSerial} (null for the first),
 * {@code names}, {@code addedNames} and {@code removedNames} against the previous serial, {@code
 * notBefore}, {@code notAfter}, {@code staging}, {@code source}. {@code eventId} and {@code
 * occurredAt} travel on the envelope. Never the key.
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
    Instant occurredAt)
    implements QitsEvent {}
