-- migration-guard: platform-only
-- AI Grid control text (P-18, part 1): real "why it matters" text for the 20 paused rules whose security intent was
-- the placeholder "Prevent the risk condition described by <ID>." Their descriptions and fixes were already real.
-- The text is part of each package, so each package gets a new digest; the rules are VALIDATED, unpinned, not
-- available and have no release decision, so no approval is involved and none is written.
-- Live (PUBLISHED) rules and the 2.0.0 previews of live rules are not changed here: a live package is approved by
-- digest, and changing the digest of a phase-1 version pauses that rule's distribution
-- (invalidate_ai_grid_phase_1_preview_on_digest_change), so a 2.0.0 edit would pause the live 1.0.0. Their text
-- needs a new reviewed version; see "Control text" in docs/business-logic-guide.md.
-- The checks name rule IDs, never counts.

CREATE TEMPORARY TABLE v44_text ON COMMIT DROP AS
SELECT * FROM (VALUES
    ('AGCF-AGT-011', '1.0.0', '340141ddf2fa98677af2a5036e39a96a968fb15c54f74e646268dcf5b8923fa5', '4611b3e0e773c8ad9b6efcabbfbe39b2d46a01bbbb3f0b54449da7aa3097c319', 'AGCF-OBJ-AGT-011', 'Let an agent run only code you reviewed: a tool function acts with its own permissions whenever the model asks it to.'),
    ('AGCF-AGT-012', '1.0.0', 'adece6656c60985530f4ad66374f5ac55e23c354c289bdea57033a6a25a8b282', 'f6c412975b1075c18ccf79f45e211e7097d15a9262d79768dc793c7c66c15f77', 'AGCF-OBJ-AGT-012', 'Keep an AI identity inside its own account, so a misled or compromised agent cannot reach data or roles in other accounts.'),
    ('AGCF-AGT-013', '1.0.0', 'be0f2399f466b2e1d1302f6e098ded40a2a22a700921dfe13c173dd78b6f03a2', '952af32914933971db6ab7f0c7663881149c7280edf49fe990525b49ec2e15e5', 'AGCF-OBJ-AGT-013', 'Stop an AI identity from gaining more power than it was given by passing or assuming a stronger role.'),
    ('AGCF-AGT-014', '1.0.0', '8d397dc59241122bf1a968373fc2f0d59e00a3ac7ce556ea1f8cf0dc5407139e', 'fed186723f0dda7401c617876115f1e65a43377a00d1db2625c2c40ce0e284cd', 'AGCF-OBJ-AGT-014', 'Limit agents to kinds of tool you reviewed, because each tool lets the model act outside the conversation.'),
    ('AGCF-AGT-015', '1.0.0', 'e6100fae005855eeeedfaf28336f5567891d28b9482018ffae9eb1dd7e1e09ff', 'c0141c9a75dfada5b333827a76a1149db0a6416372f9a53291d3446c8a528dca', 'AGCF-OBJ-AGT-015', 'Keep the powerful roles of AI identities to the places you approved, so a misled agent cannot change resources anywhere else.'),
    ('AGCF-AGT-016', '1.0.0', '293e2a2f034a4c4f1d9e35219f30cfe422c5d4fe428f2940969db20cb696f3a5', 'eb0efe2b6e37c198dbd8a848bb7b28813c9440623977a0a10d10123f572400dc', 'AGCF-OBJ-AGT-016', 'Stop an AI identity from granting access to itself or others, which would turn one compromised agent into control over everything that role can reach.'),
    ('AGCF-DAT-005', '1.0.0', '3ab3aa76ada7f39681244b276cb4f12b157f2cacdd9dac4ccbc267746178034b', '78bc468e0f5d263eb84119b1679aec68a4211c05faa2849896a7feff643938d5', 'AGCF-OBJ-DAT-005', 'Know whether a store holds sensitive data before agents read from it; until it has been scanned, nobody can judge what an agent could expose.'),
    ('AGCF-DAT-006', '1.0.0', '4a3e94368f72026fef0ca0ebbe4c4d4a86e966305bb34f42036a6cf928455b0d', '2fafac9eb157290780bc5918dbc86b814f4c4831db247c4f2ec91e0d18b3e2a3', 'AGCF-OBJ-DAT-006', 'Make sure one setting change cannot make an AI data store public, so training and retrieval data stay private.'),
    ('AGCF-DAT-007', '1.0.0', 'd03caeaa0903204d3a0364abe5b82e9a1afa4540f1cbfdbb70b7db39cc5359ec', '09ab91f03522a7feb2d04d0b272f8ccfd26a87bd32f2450b2f259c2cd4ac08ab', 'AGCF-OBJ-DAT-007', 'Keep knowledge bases on source types you reviewed, because anything they ingest can be retrieved and repeated by the agent.'),
    ('AGCF-DAT-008', '1.0.0', 'eb767d364f20ffa8f4dcbb66667aee4c7d693ccc6613734ad590e2d01610b504', '583089dd8594e24a2a336ab8e13f534bf4d07a9cd1b599968eb321d38f95276c', 'AGCF-OBJ-DAT-008', 'Make data deleted at the source leave the knowledge base the way you decided, so agents do not keep retrieving content that was removed.'),
    ('AGCF-DAT-009', '1.0.0', '12992c83308c641961923c9c186ec53e296eef629ffd451253f788e6fa70bc86', '67e405fc73c21efaac753940ca9e1c896485e3ebc3a9b920fd1aec2ed46d2e2b', 'AGCF-OBJ-DAT-009', 'Let only accounts you approved read AI data, so another account cannot read or change training or retrieval data.'),
    ('AGCF-DAT-010', '1.0.0', '78bf82a65c56adb5501836a981e761e3705ec4f0068948466fcc224426a96292', '2ff2371ff183c620ec7139098cf599f197bf0fb0ef1ae5faa7c6b1fbaa4990ed', 'AGCF-OBJ-DAT-010', 'Keep vector stores off the public network, so embeddings and the documents behind them cannot be reached from the internet.'),
    ('AGCF-DAT-011', '1.0.0', '376d01209fd5b330387ed06c37f902f1dad5035fb7c32739abbff0fcdb3b952b', 'c7f5638202847dadacc2406f5d48ac425c7f18935f9b57d812d273ac9fbbcb1b', 'AGCF-OBJ-DAT-011', 'Connect search data sources with a managed identity, not a stored key or password that can leak and does not expire.'),
    ('AGCF-DAT-012', '1.0.0', '859bdc6206305578f452941529c7536d2ebcb18a0001b33f456d2566fc153c8d', '9bb39da848ac0e86794c2db752668515c407ec820fd27faa292e61f87c467635', 'AGCF-OBJ-DAT-012', 'Accept traffic to AI data stores only from networks you chose, so stored data is not reachable from anywhere on the internet.'),
    ('AGCF-GRD-010', '1.0.0', '146ac512d7087b994fd99a65d375993088de9de6c42e0b8f840b4305b04387fd', '272e37196c0a55cef1e2f09d7e30da4d78683667324970cde295017ac599f25e', 'AGCF-OBJ-GRD-010', 'Stop agents that reach sensitive data from returning personal data in their answers.'),
    ('AGCF-MDL-004', '1.0.0', 'cfca6dd54cad4819d295bd450cce30ad00ee879368f607b99df891a8f30458bf', '7fc70442dda30d06b8b44cc863f9300e50b50c78df5f9e59a291aeffa1710538', 'AGCF-OBJ-MDL-004', 'Stop a model container from sending data out or fetching code while it runs.'),
    ('AGCF-SVC-008', '1.0.0', 'd4c4bbdd2910e534e3498008a7b84e986332cd962f95e7d8945fb9ae9fde901c', '1e0ad7d363731f146329b65edb6c788acd213c533ed7d43fc15dbba8961ca384', 'AGCF-OBJ-SVC-008', 'Keep AI compute on machine types you approved for cost, capacity and isolation.'),
    ('AGCF-SVC-009', '1.0.0', 'e16a0a1043601328318b0c9dfbb70eae3b4e00b7f7940e46d6b6c3e133a6ad7a', '7f1bddaef2fe3a00a9b79f8ec6110013dc2bd24da052ee0c27393cb1b837cc92', 'AGCF-OBJ-SVC-009', 'Keep AI workspaces inside a private network, so their notebooks and jobs are not reachable through public endpoints.'),
    ('AGCF-SVC-010', '1.0.0', '9be5ff37a76b7079d3b8d642a7403241a41dd6d9d89b11189f6103b704d92d42', 'ee855b1e433f5a057b475bc99a4ee373ce7c2f1ec59a7f7ddad93de7fbe3c380', 'AGCF-OBJ-SVC-010', 'Stop notebook users from having root, which lets them change the instance, install software and read its credentials.'),
    ('AGCF-SVC-011', '1.0.0', '535c0451b970dcf639ce3497212dd9a8b60203836d0581a66e778f8940ae4f72', 'abfc22b4dd4690a36230d2794016d260c01eb113694c9ddd70fe7ef86f220d5b', 'AGCF-OBJ-SVC-011', 'Keep powerful roles on AI resources to kinds of account you approved, such as managed identities, and away from guests and shared accounts.')) v(policy_id, version, old_digest, new_digest, objective_id, security_intent);

DO $$
DECLARE bad text;
BEGIN
    SELECT string_agg(t.policy_id, ', ' ORDER BY t.policy_id) INTO bad
      FROM v44_text t
      LEFT JOIN platform.ai_grid_policy_versions p ON p.policy_id = t.policy_id AND p.version = t.version
     WHERE p.policy_id IS NULL OR p.lifecycle <> 'VALIDATED' OR p.package_digest <> t.old_digest
        OR EXISTS (SELECT 1 FROM platform.ai_grid_policy_release_decisions r
                    WHERE r.policy_id = t.policy_id AND r.decision = 'APPROVED')
        OR EXISTS (SELECT 1 FROM platform.ai_grid_policy_distribution d
                    WHERE d.policy_id = t.policy_id AND (d.available OR d.pinned_version IS NOT NULL))
        OR EXISTS (SELECT 1 FROM platform.ai_grid_policy_versions live
                    WHERE live.policy_id = t.policy_id AND live.lifecycle IN ('APPROVED','CANARY','PUBLISHED'));
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'Platform V44 changes only paused, unapproved AI Grid rules; not so: %', bad;
    END IF;
END $$;

UPDATE platform.ai_grid_policy_versions p
   SET package_digest = t.new_digest
  FROM v44_text t
 WHERE p.policy_id = t.policy_id AND p.version = t.version AND p.package_digest = t.old_digest;

UPDATE platform.ai_grid_control_objectives o
   SET security_intent = t.security_intent
  FROM v44_text t
 WHERE o.control_objective_id = t.objective_id AND o.security_intent LIKE 'Prevent the risk condition described by %';

DO $$
DECLARE bad text;
BEGIN
    SELECT string_agg(t.policy_id, ', ' ORDER BY t.policy_id) INTO bad
      FROM v44_text t
      JOIN platform.ai_grid_policy_versions p ON p.policy_id = t.policy_id AND p.version = t.version
      JOIN platform.ai_grid_control_objectives o ON o.control_objective_id = p.control_objective_id
     WHERE p.package_digest <> t.new_digest OR p.lifecycle <> 'VALIDATED' OR o.security_intent <> t.security_intent
        OR EXISTS (SELECT 1 FROM platform.ai_grid_policy_distribution d WHERE d.policy_id = t.policy_id AND d.available);
    IF bad IS NOT NULL OR (SELECT count(*) FROM v44_text t JOIN platform.ai_grid_policy_versions p
                            ON p.policy_id = t.policy_id AND p.version = t.version) <> (SELECT count(*) FROM v44_text) THEN
        RAISE EXCEPTION 'Platform V44 control text did not apply: %', coalesce(bad, 'missing rule');
    END IF;
END $$;
