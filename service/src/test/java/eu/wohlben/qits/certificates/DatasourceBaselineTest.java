package eu.wohlben.qits.certificates;

import eu.wohlben.qits.archrules.DatasourceBaselineRules;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

/** Every postgres datasource carries the patient-driver baseline (qits-db-core). */
@QuarkusTest
public class DatasourceBaselineTest {

  @Test
  public void everyPostgresDatasourceCarriesTheBaseline() {
    DatasourceBaselineRules.assertBaseline();
  }
}
