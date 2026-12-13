package com.prototype.vulnwatch.aisecurity.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.BooleanNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext.AcceptedFact;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext.Candidate;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext.Definition;
import com.prototype.vulnwatch.aisecurity.service.FindingRiskContext.ExposurePath;
import com.prototype.vulnwatch.service.FindingRiskAttributes.AiContext;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class FindingRiskContextTest {

    private static final Instant NOW = Instant.parse("2026-12-12T12:00:00Z");

    static Stream<Arguments> booleanFacts() {
        Function<AiContext, Boolean> reachable = AiContext::internetReachable;
        Function<AiContext, Boolean> publicAccess = AiContext::publicAccessConfigured;
        Function<AiContext, Boolean> secret = AiContext::secretAccess;
        Function<AiContext, Boolean> sensitive = AiContext::sensitiveData;
        Function<AiContext, Boolean> external = AiContext::externalFacingAgent;
        Function<AiContext, Boolean> autonomous = AiContext::autonomousExecution;
        Function<AiContext, Boolean> privileged = AiContext::privilegedIdentity;
        return Stream.of(
                Arguments.of("network.internet_reachability_verified", reachable),
                Arguments.of("network.effective_public_network_exposure", reachable),
                Arguments.of("network.public_access_configured", publicAccess),
                Arguments.of("data.storage_public_blob_access", publicAccess),
                Arguments.of("data.vector_store_public_network_access", publicAccess),
                Arguments.of("mcp.endpoint_public_without_adequate_auth", publicAccess),
                Arguments.of("mcp.bot_public_without_strong_auth", publicAccess),
                Arguments.of("impact.secret_or_consequential_access_confirmed", secret),
                Arguments.of("search.data_source_secret_authentication", secret),
                Arguments.of("data.sensitive_access_confirmed", sensitive),
                Arguments.of("data.sensitivity_confirmed", sensitive),
                Arguments.of("mcp.external_or_unapproved_verified", external),
                Arguments.of("agent.autonomous_execution_verified", autonomous),
                Arguments.of("agent.code_interpreter_enabled_configured", autonomous),
                Arguments.of("identity.effective_excessive_privilege_derived", privileged),
                Arguments.of("identity.high_impact_wildcard_permission", privileged),
                Arguments.of("identity.can_elevate_access", privileged),
                Arguments.of("identity.unapproved_privileged_role_access", privileged));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("booleanFacts")
    void eachFactSetsItsOptionTrueFalseOrUnknown(String factKey, Function<AiContext, Boolean> option) {
        assertThat(option.apply(context(fact(factKey, BooleanNode.TRUE)))).isTrue();
        assertThat(option.apply(context(fact(factKey, BooleanNode.FALSE)))).isFalse();
        assertThat(option.apply(FindingRiskContext.context(List.of(), List.of()))).isNull();
    }

    @Test
    void anyTrueFactAcrossArtifactsWins() {
        AiContext ctx = FindingRiskContext.context(List.of(
                fact("network.public_access_configured", BooleanNode.FALSE),
                fact("data.storage_public_blob_access", BooleanNode.TRUE)), List.of());
        assertThat(ctx.publicAccessConfigured()).isTrue();
    }

    @Test
    void publicBotChannelsAreExternalFacingAndTeamsIsNot() {
        for (String channel : List.of("WebChatChannel", "DirectLineChannel", "FacebookChannel", "SlackChannel",
                "TelegramChannel", "SmsChannel", "EmailChannel", "LineChannel", "webchat")) {
            assertThat(context(fact("bot.channel_type_configured", TextNode.valueOf(channel))).externalFacingAgent())
                    .as(channel).isTrue();
        }
        assertThat(context(fact("bot.channel_type_configured", TextNode.valueOf("MsTeamsChannel")))
                .externalFacingAgent()).isFalse();
    }

    @Test
    void exposurePathsSetPathOptionsWithHighestSeverity() {
        AiContext ctx = FindingRiskContext.context(List.of(), List.of(
                new ExposurePath(UUID.randomUUID(), "HIGH"), new ExposurePath(UUID.randomUUID(), "CRITICAL")));
        assertThat(ctx.onValidatedExposurePath()).isTrue();
        assertThat(ctx.exposurePathSeverity()).isEqualTo("CRITICAL");
        assertThat(FindingRiskContext.context(List.of(), List.of()).onValidatedExposurePath()).isNull();
    }

    @Test
    void everyRuleFactIsMapped() {
        assertThat(FindingRiskContext.FACT_KEYS).hasSize(FindingRiskContext.RULES.size());
    }

    // ── acceptance (mirrors AiGridAssessmentService.issue) ────────────────────

    private static final Definition CONFIG = new Definition("BOOLEAN", Set.of("CONFIGURATION"), 86_400);
    private static final Definition VALIDATING = new Definition("BOOLEAN", Set.of("GRAPH_ANALYSIS"), 3_600);

    @Test
    void acceptsKnownCurrentGovernedFactAndReportsWhenItStopsCounting() {
        AcceptedFact accepted = FindingRiskContext.accept(candidate("KNOWN", "CONFIGURATION", NOW.minusSeconds(60),
                null), CONFIG, NOW);
        assertThat(accepted).isNotNull();
        assertThat(accepted.countsUntil()).isEqualTo(NOW.minusSeconds(60).plusSeconds(86_400));

        AcceptedFact bounded = FindingRiskContext.accept(candidate("KNOWN", "GRAPH_ANALYSIS", NOW.minusSeconds(60),
                NOW.plusSeconds(600)), VALIDATING, NOW);
        assertThat(bounded.countsUntil()).isEqualTo(NOW.plusSeconds(600));
    }

    @Test
    void rejectsUnknownErrorStaleExpiredFutureUngovernedAndTooOldFacts() {
        for (String state : List.of("UNKNOWN", "ERROR", "STALE")) {
            assertThat(FindingRiskContext.accept(candidate(state, "CONFIGURATION", NOW, null), CONFIG, NOW)).isNull();
        }
        assertThat(FindingRiskContext.accept(candidate("KNOWN", "GRAPH_ANALYSIS", NOW.minusSeconds(120),
                NOW.minusSeconds(1)), VALIDATING, NOW)).as("past valid_until").isNull();
        assertThat(FindingRiskContext.accept(candidate("KNOWN", "CONFIGURATION", NOW.plusSeconds(5), null),
                CONFIG, NOW)).as("observed in the future").isNull();
        assertThat(FindingRiskContext.accept(candidate("KNOWN", "CONFIGURATION", NOW.minusSeconds(60),
                NOW.plusSeconds(60)), VALIDATING, NOW)).as("evidence class not allowed").isNull();
        assertThat(FindingRiskContext.accept(candidate("KNOWN", "GRAPH_ANALYSIS", NOW.minusSeconds(3_601),
                NOW.plusSeconds(60)), VALIDATING, NOW)).as("older than max age").isNull();
        assertThat(FindingRiskContext.accept(candidate("KNOWN", "CONFIGURATION", NOW, null), null, NOW))
                .as("no definition").isNull();
        assertThat(FindingRiskContext.accept(new Candidate("k", "STRING", TextNode.valueOf("x"), "KNOWN",
                "CONFIGURATION", NOW, null), CONFIG, NOW)).as("wrong value type").isNull();
    }

    private static AiContext context(AcceptedFact fact) {
        return FindingRiskContext.context(List.of(fact), List.of());
    }

    private static AcceptedFact fact(String key, JsonNode value) {
        return new AcceptedFact(key, value, NOW.plusSeconds(3_600));
    }

    private static Candidate candidate(String state, String evidenceClass, Instant observedAt, Instant validUntil) {
        return new Candidate("network.public_access_configured", "BOOLEAN", BooleanNode.TRUE, state, evidenceClass,
                observedAt, validUntil);
    }
}
