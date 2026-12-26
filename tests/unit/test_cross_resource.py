"""Tests for v2.2.0 cross-resource (dependency graph) rule evaluation."""

import pytest
from tmac.engine.matcher import Matcher, build_edge_index
from tmac.graph.builder import GraphEdge
from tmac.models.resource import ResourceModel
from tmac.models.rule import CheckCondition, RelatedResourceCheck, ThreatRule


# ── Helpers ────────────────────────────────────────────────────────────────

def _resource(resource_type, name, **attrs):
    return ResourceModel(
        resource_type=resource_type,
        name=name,
        attributes=attrs,
        source_file="test.tf",
        line_number=1,
    )


def _rule(rule_id, resource_type, check, related_check=None):
    return ThreatRule(
        id=rule_id,
        name=rule_id,
        resource_type=resource_type,
        check=check,
        related_check=related_check,
        severity="Critical",
        stride="Tampering",
        description="test",
        mitigation="test",
    )


# ── build_edge_index ───────────────────────────────────────────────────────

class TestBuildEdgeIndex:
    def test_basic(self):
        edges = [
            GraphEdge(source="aws_instance.web", target="aws_security_group.sg1", attribute="vpc_security_group_ids"),
            GraphEdge(source="aws_instance.web", target="aws_security_group.sg2", attribute="vpc_security_group_ids"),
        ]
        idx = build_edge_index(edges)
        assert "aws_security_group.sg1" in idx[("aws_instance.web", "vpc_security_group_ids")]
        assert "aws_security_group.sg2" in idx[("aws_instance.web", "vpc_security_group_ids")]

    def test_empty(self):
        assert build_edge_index([]) == {}

    def test_multiple_attributes(self):
        edges = [
            GraphEdge(source="aws_lambda_function.fn", target="aws_iam_role.r", attribute="role"),
            GraphEdge(source="aws_lambda_function.fn", target="aws_vpc.v", attribute="vpc_config"),
        ]
        idx = build_edge_index(edges)
        assert idx[("aws_lambda_function.fn", "role")] == ["aws_iam_role.r"]
        assert idx[("aws_lambda_function.fn", "vpc_config")] == ["aws_vpc.v"]


# ── Cross-resource matching ────────────────────────────────────────────────

class TestCrossResourceMatching:
    """EC2 → SecurityGroup pattern (most common cross-resource threat)."""

    def _setup(self, sg_attrs):
        ec2 = _resource("aws_instance", "web",
                         vpc_security_group_ids=["${aws_security_group.open_sg.id}"])
        sg = _resource("aws_security_group", "open_sg", **sg_attrs)

        edges = [GraphEdge(
            source="aws_instance.web",
            target="aws_security_group.open_sg",
            attribute="vpc_security_group_ids",
        )]
        edge_index = build_edge_index(edges)
        resource_index = {
            "aws_instance.web": ec2,
            "aws_security_group.open_sg": sg,
        }
        rule = _rule(
            "TMAC-TEST-CROSS-001",
            "aws_instance",
            check=CheckCondition(attribute="vpc_security_group_ids", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="vpc_security_group_ids",
                resource_type="aws_security_group",
                check=CheckCondition(
                    attribute="ingress.from_port",
                    condition="equals",
                    values=[22],
                    and_check=CheckCondition(
                        attribute="ingress.cidr_blocks",
                        condition="contains",
                        values=["0.0.0.0/0"],
                    ),
                ),
            ),
        )
        return [ec2, sg], [rule], edge_index, resource_index

    def test_cross_resource_finding_when_sg_open(self):
        sg_attrs = {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}
        resources, rules, edge_index, resource_index = self._setup(sg_attrs)

        findings = Matcher().match(resources, rules,
                                   edge_index=edge_index, resource_index=resource_index)

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "TMAC-TEST-CROSS-001"
        assert f.resource_type == "aws_instance"
        assert f.resource_name == "web"
        assert f.related_resource_type == "aws_security_group"
        assert f.related_resource_name == "open_sg"

    def test_no_finding_when_sg_restricted(self):
        sg_attrs = {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}]}
        resources, rules, edge_index, resource_index = self._setup(sg_attrs)

        findings = Matcher().match(resources, rules,
                                   edge_index=edge_index, resource_index=resource_index)
        assert findings == []

    def test_no_finding_without_graph(self):
        """When edge_index/resource_index are absent, cross-resource rules don't fire."""
        sg_attrs = {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}
        resources, rules, _, _ = self._setup(sg_attrs)

        findings = Matcher().match(resources, rules)  # no graph
        assert findings == []

    def test_no_finding_when_sg_type_mismatch(self):
        """Edge points to wrong resource type — should not fire."""
        ec2 = _resource("aws_instance", "web",
                         vpc_security_group_ids=["${aws_network_acl.wrong.id}"])
        wrong = _resource("aws_network_acl", "wrong",
                          ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}])
        edges = [GraphEdge(
            source="aws_instance.web",
            target="aws_network_acl.wrong",
            attribute="vpc_security_group_ids",
        )]
        edge_index = build_edge_index(edges)
        resource_index = {"aws_instance.web": ec2, "aws_network_acl.wrong": wrong}

        rule = _rule(
            "TMAC-TEST-CROSS-TYPE-001",
            "aws_instance",
            check=CheckCondition(attribute="vpc_security_group_ids", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="vpc_security_group_ids",
                resource_type="aws_security_group",   # expects SG, gets NACL
                check=CheckCondition(attribute="ingress.from_port", condition="equals", values=[22]),
            ),
        )
        findings = Matcher().match([ec2, wrong], [rule],
                                   edge_index=edge_index, resource_index=resource_index)
        assert findings == []


class TestSingleResourceBackwardCompat:
    """Existing single-resource rules must still work without any graph."""

    def test_single_resource_still_fires(self):
        sg = _resource("aws_security_group", "open",
                        ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}])
        rule = _rule(
            "TMAC-TEST-SG-001",
            "aws_security_group",
            check=CheckCondition(
                attribute="ingress.from_port",
                condition="equals",
                values=[22],
                and_check=CheckCondition(
                    attribute="ingress.cidr_blocks",
                    condition="contains",
                    values=["0.0.0.0/0"],
                ),
            ),
        )
        findings = Matcher().match([sg], [rule])
        assert len(findings) == 1
        assert findings[0].related_resource_name is None

    def test_ignore_map_still_works(self):
        sg = _resource("aws_security_group", "open",
                        ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}])
        rule = _rule(
            "TMAC-TEST-SG-002",
            "aws_security_group",
            check=CheckCondition(attribute="ingress.from_port", condition="equals", values=[22]),
        )
        findings = Matcher().match([sg], [rule], ignore_map={"open": ["*"]})
        assert findings == []


class TestMultipleRelatedResources:
    """Multiple SGs attached to one EC2 — should fire on the first offending one."""

    def test_first_offending_sg_produces_one_finding(self):
        ec2 = _resource("aws_instance", "web",
                         vpc_security_group_ids=[
                             "${aws_security_group.safe_sg.id}",
                             "${aws_security_group.open_sg.id}",
                         ])
        safe = _resource("aws_security_group", "safe_sg",
                          ingress=[{"from_port": 443, "cidr_blocks": ["0.0.0.0/0"]}])
        open_sg = _resource("aws_security_group", "open_sg",
                             ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}])

        edges = [
            GraphEdge(source="aws_instance.web", target="aws_security_group.safe_sg",
                      attribute="vpc_security_group_ids"),
            GraphEdge(source="aws_instance.web", target="aws_security_group.open_sg",
                      attribute="vpc_security_group_ids"),
        ]
        edge_index = build_edge_index(edges)
        resource_index = {
            "aws_instance.web": ec2,
            "aws_security_group.safe_sg": safe,
            "aws_security_group.open_sg": open_sg,
        }
        rule = _rule(
            "TMAC-TEST-MULTI-001",
            "aws_instance",
            check=CheckCondition(attribute="vpc_security_group_ids", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="vpc_security_group_ids",
                resource_type="aws_security_group",
                check=CheckCondition(
                    attribute="ingress.from_port",
                    condition="equals",
                    values=[22],
                    and_check=CheckCondition(
                        attribute="ingress.cidr_blocks",
                        condition="contains",
                        values=["0.0.0.0/0"],
                    ),
                ),
            ),
        )
        findings = Matcher().match([ec2, safe, open_sg], [rule],
                                   edge_index=edge_index, resource_index=resource_index)
        # Exactly one finding on the EC2, referencing the open SG
        assert len(findings) == 1
        assert findings[0].related_resource_name == "open_sg"

    def test_all_safe_sgs_no_finding(self):
        ec2 = _resource("aws_instance", "web",
                         vpc_security_group_ids=[
                             "${aws_security_group.sg1.id}",
                             "${aws_security_group.sg2.id}",
                         ])
        sg1 = _resource("aws_security_group", "sg1",
                          ingress=[{"from_port": 443, "cidr_blocks": ["0.0.0.0/0"]}])
        sg2 = _resource("aws_security_group", "sg2",
                          ingress=[{"from_port": 443, "cidr_blocks": ["10.0.0.0/8"]}])

        edges = [
            GraphEdge(source="aws_instance.web", target="aws_security_group.sg1",
                      attribute="vpc_security_group_ids"),
            GraphEdge(source="aws_instance.web", target="aws_security_group.sg2",
                      attribute="vpc_security_group_ids"),
        ]
        edge_index = build_edge_index(edges)
        resource_index = {
            "aws_instance.web": ec2,
            "aws_security_group.sg1": sg1,
            "aws_security_group.sg2": sg2,
        }
        rule = _rule(
            "TMAC-TEST-MULTI-002",
            "aws_instance",
            check=CheckCondition(attribute="vpc_security_group_ids", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="vpc_security_group_ids",
                resource_type="aws_security_group",
                check=CheckCondition(
                    attribute="ingress.from_port",
                    condition="equals",
                    values=[22],
                    and_check=CheckCondition(
                        attribute="ingress.cidr_blocks",
                        condition="contains",
                        values=["0.0.0.0/0"],
                    ),
                ),
            ),
        )
        findings = Matcher().match([ec2, sg1, sg2], [rule],
                                   edge_index=edge_index, resource_index=resource_index)
        assert findings == []


# ── Multi-hop (3-hop) tests ────────────────────────────────────────────────

class TestMultiHopChain:
    """A→B→C: ECS Service → Task Definition → IAM Role."""

    def _build_ecs_chain(self, role_policy: str):
        """Build a 3-resource chain with the given IAM role inline policy."""
        svc = _resource("aws_ecs_service", "app",
                        task_definition="${aws_ecs_task_definition.app.arn}")
        td = _resource("aws_ecs_task_definition", "app",
                       task_role_arn="${aws_iam_role.task_role.arn}",
                       execution_role_arn="${aws_iam_role.exec_role.arn}")
        role = _resource("aws_iam_role", "task_role",
                         iam_name="task_role",
                         inline_policy=[{"name": "p", "policy": role_policy}])

        edges = [
            GraphEdge(source="aws_ecs_service.app",
                      target="aws_ecs_task_definition.app",
                      attribute="task_definition"),
            GraphEdge(source="aws_ecs_task_definition.app",
                      target="aws_iam_role.task_role",
                      attribute="task_role_arn"),
        ]
        edge_index = build_edge_index(edges)
        resource_index = {
            "aws_ecs_service.app": svc,
            "aws_ecs_task_definition.app": td,
            "aws_iam_role.task_role": role,
        }
        return [svc, td, role], edge_index, resource_index

    def _make_3hop_rule(self):
        from tmac.models.rule import RelatedResourceCheck
        return _rule(
            "TMAC-TEST-3HOP-001",
            "aws_ecs_service",
            check=CheckCondition(attribute="task_definition", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="task_definition",
                resource_type="aws_ecs_task_definition",
                check=CheckCondition(attribute="task_role_arn", condition="exists"),
                and_then=RelatedResourceCheck(
                    via_attribute="task_role_arn",
                    resource_type="aws_iam_role",
                    check=CheckCondition(
                        attribute="inline_policy.policy",
                        condition="contains",
                        values=['"*"'],
                    ),
                ),
            ),
        )

    def test_3hop_fires_on_wildcard_role(self):
        resources, edge_index, resource_index = self._build_ecs_chain(
            '{"Statement":[{"Effect":"Allow","Action":["*"],"Resource":["*"]}]}'
        )
        rule = self._make_3hop_rule()
        findings = Matcher().match(resources, [rule],
                                   edge_index=edge_index, resource_index=resource_index)

        assert len(findings) == 1
        f = findings[0]
        assert f.resource_type == "aws_ecs_service"
        assert f.resource_name == "app"
        # Terminal resource is the IAM role
        assert f.related_resource_type == "aws_iam_role"
        assert f.related_resource_name == "task_role"

    def test_3hop_no_finding_when_role_scoped(self):
        resources, edge_index, resource_index = self._build_ecs_chain(
            '{"Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::my-bucket/*"]}]}'
        )
        rule = self._make_3hop_rule()
        findings = Matcher().match(resources, [rule],
                                   edge_index=edge_index, resource_index=resource_index)
        assert findings == []

    def test_3hop_no_finding_without_graph(self):
        resources, _, _ = self._build_ecs_chain(
            '{"Statement":[{"Resource":["*"]}]}'
        )
        rule = self._make_3hop_rule()
        # No graph — cross-resource rules must not fire
        findings = Matcher().match(resources, [rule])
        assert findings == []

    def test_3hop_intermediate_missing_does_not_crash(self):
        """Edge to intermediate exists but intermediate missing from resource_index."""
        from tmac.models.rule import RelatedResourceCheck
        svc = _resource("aws_ecs_service", "app",
                        task_definition="${aws_ecs_task_definition.missing.arn}")
        edges = [GraphEdge(
            source="aws_ecs_service.app",
            target="aws_ecs_task_definition.missing",
            attribute="task_definition",
        )]
        edge_index = build_edge_index(edges)
        # resource_index does NOT contain the task definition
        resource_index = {"aws_ecs_service.app": svc}

        rule = _rule(
            "TMAC-TEST-3HOP-MISSING",
            "aws_ecs_service",
            check=CheckCondition(attribute="task_definition", condition="exists"),
            related_check=RelatedResourceCheck(
                via_attribute="task_definition",
                resource_type="aws_ecs_task_definition",
                check=CheckCondition(attribute="task_role_arn", condition="exists"),
                and_then=RelatedResourceCheck(
                    via_attribute="task_role_arn",
                    resource_type="aws_iam_role",
                    check=CheckCondition(
                        attribute="inline_policy.policy",
                        condition="contains",
                        values=['"*"'],
                    ),
                ),
            ),
        )
        # Must not raise — just return no findings
        findings = Matcher().match([svc], [rule],
                                   edge_index=edge_index, resource_index=resource_index)
        assert findings == []


class TestMultiHopRulesLoad:
    """Verify that multi-hop rules load correctly from YAML."""

    def test_multihop_rules_present(self):
        from tmac.engine.rule_loader import RuleLoader
        rules = RuleLoader().load_rules()
        multihop = [r for r in rules if r.related_check and r.related_check.and_then]
        ids = {r.id for r in multihop}
        assert "TMAC-AWS-CROSS3-ECS-TASK-ROLE-001" in ids
        assert "TMAC-AWS-CROSS3-ECS-EXEC-ROLE-001" in ids
        assert "TMAC-AWS-CROSS3-ASG-LC-SG-SSH-001" in ids
        assert len(multihop) >= 4

    def test_multihop_rule_has_and_then(self):
        from tmac.engine.rule_loader import RuleLoader
        rules = RuleLoader().load_rules()
        rule = next(r for r in rules if r.id == "TMAC-AWS-CROSS3-ECS-TASK-ROLE-001")
        assert rule.related_check is not None
        assert rule.related_check.and_then is not None
        assert rule.related_check.and_then.resource_type == "aws_iam_role"
