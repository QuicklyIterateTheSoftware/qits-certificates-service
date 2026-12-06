package eu.wohlben.qits.certificates.events;

import eu.wohlben.qits.eventstream.QitsEvent;
import io.quarkus.runtime.annotations.RegisterForReflection;
import java.time.Instant;
import java.util.UUID;

/**
 * A holder still holds a public certificate serial that is not the current one, and that serial
 * expires within seven days (qits-3258, contract E2). Published daily per such holder until it
 * fetches a newer serial or its serial expires.
 *
 * <p>Payload: {@code kind} ("public"), {@code holder} ({@code application:<app>}), {@code serial}
 * (the one it holds), {@code notAfter} (that serial's) and {@code currentSerial}.
 */
@RegisterForReflection
public record CertificateExpiring(
    UUID eventId,
    String kind,
    String holder,
    String serial,
    Instant notAfter,
    String currentSerial,
    Instant occurredAt)
    implements QitsEvent {}
