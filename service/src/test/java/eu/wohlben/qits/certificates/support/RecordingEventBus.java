package eu.wohlben.qits.certificates.support;

import eu.wohlben.qits.eventstream.QitsEvent;
import eu.wohlben.qits.eventstream.QitsEventBus;
import jakarta.annotation.Priority;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Singleton;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The suite's event bus: records what the service publishes and sends nothing (the suite runs
 * with {@code qits.eventstream.enabled=false}, where the real bus only logs).
 */
@Alternative
@Priority(1)
@Singleton
public class RecordingEventBus extends QitsEventBus {

  private final List<QitsEvent> published = new CopyOnWriteArrayList<>();

  @Override
  public void publish(QitsEvent event, UUID parentEventId) {
    published.add(event);
  }

  /** What was published of {@code type}, in order. */
  public <E extends QitsEvent> List<E> published(Class<E> type) {
    return published.stream().filter(type::isInstance).map(type::cast).toList();
  }

  public void clear() {
    published.clear();
  }
}
