package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.eventstream.QitsDurableEventListener;
import eu.wohlben.qits.eventstream.control.CanonicalJson;
import eu.wohlben.qits.eventstream.control.EventFrame;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.util.Locale;
import java.util.Set;
import org.jboss.logging.Logger;

/**
 * qits-projects' project lifecycle, kept for the public certificate's names (ported from
 * qits-edge's {@code ProjectLifecycleSubscriber}). Replays from the epoch: the projection has no
 * other seed.
 *
 * <p>Only a GROWN slug set asks for a reconcile. A deleted project's names stay valid and age out
 * at the next renewal; ordering for a removal would spend one of Let's Encrypt's five duplicate
 * certificates a week.
 */
@ApplicationScoped
public class ProjectLifecycleListener implements QitsDurableEventListener {

  static final String CREATED = "ProjectCreated";
  static final String CHANGED = "ProjectChanged";
  static final String DELETED = "ProjectDeleted";
  static final String CONSUMER_ID = "certificates-project-names";

  private static final Logger LOG = Logger.getLogger(ProjectLifecycleListener.class);

  /**
   * The local wire DTO: three fields of the payload, unknown ones ignored. A missing {@code
   * supportsEnvironments} (frames from before the field) reads as TRUE.
   */
  @io.quarkus.runtime.annotations.RegisterForReflection
  record ProjectLifecyclePayload(String projectId, String slug, Boolean supportsEnvironments) {

    ProjectLifecyclePayload {
      supportsEnvironments = supportsEnvironments == null ? Boolean.TRUE : supportsEnvironments;
    }
  }

  @Inject CertificateProjects projects;

  @Inject PublicCertificateManager manager;

  @Override
  public String consumerId() {
    return CONSUMER_ID;
  }

  @Override
  public Set<String> signatures() {
    return Set.of(CREATED, CHANGED, DELETED);
  }

  @Override
  public boolean replayFromEpoch() {
    return true;
  }

  @Override
  public void onFrame(EventFrame frame) {
    ProjectLifecyclePayload payload = decode(frame);
    if (payload == null) {
      return;
    }
    boolean present = CREATED.equals(frame.name()) || CHANGED.equals(frame.name());
    if (!present && !DELETED.equals(frame.name())) {
      return;
    }
    String slug = payload.slug().strip().toLowerCase(Locale.ROOT);
    boolean changed;
    try {
      changed =
          projects.apply(
              slug,
              payload.projectId() == null ? "" : payload.projectId().strip(),
              present,
              payload.supportsEnvironments(),
              frame.id(),
              frame.occurredAt());
    } catch (IllegalArgumentException poison) {
      // Settled, not thrown: a throw would pin the watermark on a frame that never passes.
      LOG.warnf(
          "%s %s carries an unusable project: %s; it is settled without changing the names",
          frame.name(), frame.id(), poison.getMessage());
      return;
    }
    if (changed) {
      LOG.infof("%s the project `%s` from %s %s", present ? "added" : "retired", slug, frame.name(), frame.id());
      if (present) {
        manager.requestReconcile();
      }
    }
  }

  private static ProjectLifecyclePayload decode(EventFrame frame) {
    ProjectLifecyclePayload payload;
    try {
      payload = CanonicalJson.payloadTo(frame.payload(), ProjectLifecyclePayload.class);
    } catch (RuntimeException unreadable) {
      LOG.warnf(
          "%s %s carried an unreadable project payload: %s; it is settled unhandled",
          frame.name(), frame.id(), unreadable.getMessage());
      return null;
    }
    if (payload == null || payload.slug() == null || payload.slug().isBlank()) {
      LOG.warnf("%s %s carries no slug; it is settled unhandled", frame.name(), frame.id());
      return null;
    }
    if (!CertificateProjects.isLabel(payload.slug().strip().toLowerCase(Locale.ROOT))) {
      LOG.warnf(
          "%s %s carries `%s`, which is not a DNS label; it is settled unhandled",
          frame.name(), frame.id(), payload.slug());
      return null;
    }
    return payload;
  }
}
