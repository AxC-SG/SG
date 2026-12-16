package com.prototype.vulnwatch.packageintel;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class PublicPackageEligibilityTest {
  final ObjectMapper mapper=new ObjectMapper();
  boolean eligible(String purl,String properties,String url) throws Exception {
    return PublicPackageEligibility.eligible(purl,mapper.readTree(properties),mapper.readTree("[{\"type\":\"distribution\",\"url\":\""+url+"\"}]"));
  }
  @Test void pedigreeIsRetainedAsAnExclusionSignal() throws Exception {
    var component=mapper.readTree("{\"pedigree\":{\"ancestors\":[{\"name\":\"react\"}]},\"properties\":[{\"name\":\"keep\",\"value\":\"original\"}]}");
    var properties=PublicPackageEligibility.retainProvenance(mapper,component);
    assertEquals("keep",properties.get(0).path("name").asText());
    assertTrue(PublicPackageEligibility.blocked(properties,mapper.readTree("[]")));
  }
  @Test void exactPublicNpmDownloadIsEligibleWithoutPerPackageApproval() throws Exception {assertTrue(eligible("pkg:npm/react@18.0.0","[]","https://registry.npmjs.org/react/-/react-18.0.0.tgz"));}
  @Test void publicScopedPackageIsEligible() throws Exception {assertTrue(eligible("pkg:npm/%40babel/core@7.29.0","[]","https://registry.npmjs.org/@babel/core/-/core-7.29.0.tgz"));}
  @Test void namesAloneNeverAuthorizeExternalDisclosure() throws Exception {assertFalse(PublicPackageEligibility.eligible("pkg:npm/react@18.0.0",mapper.readTree("[]"),mapper.readTree("[]")));}
  @Test void privatePropertyOverridesPublicDownload() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0","[{\"name\":\"private\",\"value\":\"true\"}]","https://registry.npmjs.org/react/-/react-18.0.0.tgz"));}
  @Test void internalForkOverridesPublicIdentity() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0","[{\"name\":\"internal:fork\",\"value\":\"company/react\"}]","https://registry.npmjs.org/react/-/react-18.0.0.tgz"));}
  @Test void privateRegistriesAndLookalikeHostsAreExcluded() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0","[]","https://registry.npmjs.org.example.com/react/-/react-18.0.0.tgz"));}
  @Test void exactVersionIsRequired() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0","[]","https://registry.npmjs.org/react/-/react-19.0.0.tgz"));}
  @Test void credentialsAndQueriesAreExcluded() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0","[]","https://user@registry.npmjs.org/react/-/react-18.0.0.tgz"));assertFalse(eligible("pkg:npm/react@18.0.0","[]","https://registry.npmjs.org/react/-/react-18.0.0.tgz?token=secret"));}
  @Test void qualifiedIdentitiesStayExcluded() throws Exception {assertFalse(eligible("pkg:npm/react@18.0.0?repository_url=https://private.example","[]","https://registry.npmjs.org/react/-/react-18.0.0.tgz"));}
  @Test void mavenCentralCoordinatesAreChecked() throws Exception {assertTrue(eligible("pkg:maven/org.example/test.lib@1.0","[]","https://repo.maven.apache.org/maven2/org/example/test.lib/1.0/test.lib-1.0.jar"));}
  @Test void cratesHaveExactPublicArtifactIdentity() throws Exception {assertTrue(eligible("pkg:cargo/serde@1.0.0","[]","https://static.crates.io/crates/serde/serde-1.0.0.crate"));}
  @Test void malformedMavenIdentityStaysExcluded() throws Exception {assertFalse(eligible("pkg:maven/example@1","[]","https://repo.maven.apache.org/maven2/example/1/example.jar"));}
  @Test void unsupportedAutomaticRegistryStaysExcluded() throws Exception {assertFalse(eligible("pkg:pypi/example@1","[]","https://files.pythonhosted.org/packages/example.whl"));}
}
