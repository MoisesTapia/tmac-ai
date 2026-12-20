"""Tests for multi-format edge extractors and DiagramService format support."""

import pytest
from tmac.graph.builder import (
    GraphBuilder,
    TerraformEdgeExtractor,
    CloudFormationEdgeExtractor,
    KubernetesEdgeExtractor,
    BicepEdgeExtractor,
    ComposeEdgeExtractor,
    _extractor_for_format,
)
from tmac.models.resource import ResourceModel


def _res(resource_type: str, name: str, **attrs) -> ResourceModel:
    return ResourceModel(
        resource_type=resource_type,
        name=name,
        attributes=attrs,
        source_file="test.yml",
        line_number=1,
    )


# ---------------------------------------------------------------------------
# TerraformEdgeExtractor (backward compat)
# ---------------------------------------------------------------------------

class TestTerraformEdgeExtractor:
    def test_interpolation_reference(self):
        resources = [
            _res("aws_vpc", "main", cidr_block="10.0.0.0/16"),
            _res("aws_subnet", "web", vpc_id="${aws_vpc.main.id}"),
        ]
        graph = GraphBuilder().build(resources)
        edge_targets = {e.target for e in graph.edges}
        assert "aws_vpc.main" in edge_targets

    def test_no_edges_for_literals(self):
        resources = [_res("aws_instance", "web", ami="ami-12345", instance_type="t3.micro")]
        graph = GraphBuilder().build(resources)
        assert graph.edges == []

    def test_backward_compat_no_extractor_param(self):
        """build() with no extractor arg still works (default = TerraformEdgeExtractor)."""
        resources = [
            _res("aws_security_group", "app", sg_name="app"),
            _res("aws_instance", "web", security_groups=["${aws_security_group.app.id}"]),
        ]
        graph = GraphBuilder().build(resources)
        assert any(e.target == "aws_security_group.app" for e in graph.edges)


# ---------------------------------------------------------------------------
# CloudFormationEdgeExtractor
# ---------------------------------------------------------------------------

class TestCloudFormationEdgeExtractor:
    def test_ref_creates_edge(self):
        resources = [
            _res("AWS::VPC::VPC", "MyVPC", CidrBlock="10.0.0.0/16"),
            _res("AWS::EC2::Subnet", "WebSubnet", VpcId={"Ref": "MyVPC"}),
        ]
        extractor = CloudFormationEdgeExtractor(resources)
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "AWS::VPC::VPC.MyVPC" in edge_targets

    def test_getatt_creates_edge(self):
        resources = [
            _res("AWS::RDS::DBInstance", "Database", MasterUsername="admin"),
            _res("AWS::Lambda::Function", "Fn", Environment={"Fn::GetAtt": ["Database", "Endpoint.Address"]}),
        ]
        extractor = CloudFormationEdgeExtractor(resources)
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "AWS::RDS::DBInstance.Database" in edge_targets

    def test_missing_ref_produces_no_edge(self):
        resources = [_res("AWS::S3::Bucket", "MyBucket", BucketName="test")]
        extractor = CloudFormationEdgeExtractor(resources)
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        assert graph.edges == []

    def test_no_self_edges(self):
        resources = [_res("AWS::S3::Bucket", "B", SomeAttr={"Ref": "B"})]
        extractor = CloudFormationEdgeExtractor(resources)
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        assert graph.edges == []


# ---------------------------------------------------------------------------
# KubernetesEdgeExtractor
# ---------------------------------------------------------------------------

class TestKubernetesEdgeExtractor:
    def test_service_account_edge(self):
        resources = [
            _res("k8s_service_account", "default/app-sa"),
            _res("k8s_deployment", "default/web",
                 serviceAccountName="app-sa",
                 _metadata={"namespace": "default"}),
        ]
        extractor = KubernetesEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "k8s_service_account.default/app-sa" in edge_targets

    def test_volume_configmap_edge(self):
        resources = [
            _res("k8s_config_map", "default/app-config"),
            _res("k8s_pod", "default/app",
                 volumes=[{"name": "cfg", "configMap": {"name": "app-config"}}],
                 _metadata={"namespace": "default"}),
        ]
        extractor = KubernetesEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "k8s_config_map.default/app-config" in edge_targets

    def test_volume_secret_edge(self):
        resources = [
            _res("k8s_secret", "default/db-secret"),
            _res("k8s_pod", "default/app",
                 volumes=[{"name": "sec", "secret": {"secretName": "db-secret"}}],
                 _metadata={"namespace": "default"}),
        ]
        extractor = KubernetesEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "k8s_secret.default/db-secret" in edge_targets

    def test_role_ref_edge(self):
        resources = [
            _res("k8s_cluster_role", "admin-role"),
            _res("k8s_cluster_role_binding", "default/admin-binding",
                 roleRef={"kind": "ClusterRole", "name": "admin-role"},
                 _metadata={"namespace": "default"}),
        ]
        extractor = KubernetesEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "k8s_cluster_role.admin-role" in edge_targets


# ---------------------------------------------------------------------------
# ComposeEdgeExtractor
# ---------------------------------------------------------------------------

class TestComposeEdgeExtractor:
    def test_depends_on_list(self):
        resources = [
            _res("docker_service", "db"),
            _res("docker_service", "web", depends_on=["db"]),
        ]
        extractor = ComposeEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "docker_service.db" in edge_targets

    def test_depends_on_dict(self):
        resources = [
            _res("docker_service", "redis"),
            _res("docker_service", "app", depends_on={"redis": {"condition": "service_healthy"}}),
        ]
        extractor = ComposeEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "docker_service.redis" in edge_targets

    def test_volumes_from_edge(self):
        resources = [
            _res("docker_service", "data"),
            _res("docker_service", "app", volumes_from=["data:ro"]),
        ]
        extractor = ComposeEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        edge_targets = {e.target for e in graph.edges}
        assert "docker_service.data" in edge_targets

    def test_no_edges_for_external_deps(self):
        """depends_on a service not in the graph → no edge."""
        resources = [_res("docker_service", "web", depends_on=["db"])]
        extractor = ComposeEdgeExtractor()
        graph = GraphBuilder().build(resources, edge_extractor=extractor)
        assert graph.edges == []


# ---------------------------------------------------------------------------
# _extractor_for_format factory
# ---------------------------------------------------------------------------

class TestExtractorFactory:
    def test_terraform_returns_terraform_extractor(self):
        ex = _extractor_for_format("terraform", [])
        assert isinstance(ex, TerraformEdgeExtractor)

    def test_cfn_returns_cfn_extractor(self):
        ex = _extractor_for_format("cfn", [])
        assert isinstance(ex, CloudFormationEdgeExtractor)

    def test_k8s_returns_k8s_extractor(self):
        ex = _extractor_for_format("k8s", [])
        assert isinstance(ex, KubernetesEdgeExtractor)

    def test_bicep_returns_bicep_extractor(self):
        ex = _extractor_for_format("bicep", [])
        assert isinstance(ex, BicepEdgeExtractor)

    def test_compose_returns_compose_extractor(self):
        ex = _extractor_for_format("compose", [])
        assert isinstance(ex, ComposeEdgeExtractor)

    def test_unknown_falls_back_to_terraform(self):
        ex = _extractor_for_format("unknown", [])
        assert isinstance(ex, TerraformEdgeExtractor)


# ---------------------------------------------------------------------------
# DiagramService multi-format
# ---------------------------------------------------------------------------

class TestDiagramServiceMultiFormat:
    def test_compose_service_builds_nodes(self, tmp_path):
        from tmac.graph.service import DiagramService
        from tmac.parsers.compose import DockerComposeParser
        compose_file = tmp_path / "docker-compose.yml"
        compose_file.write_text(
            "services:\n  web:\n    image: nginx\n  db:\n    image: postgres\n    depends_on:\n      - web\n"
        )
        service = DiagramService(parser=DockerComposeParser(), iac_format="compose")
        graph = service.build_graph(str(tmp_path))
        node_ids = {n.id for n in graph.nodes}
        assert "docker_service.web" in node_ids
        assert "docker_service.db" in node_ids
        # depends_on should create an edge
        edge_targets = {e.target for e in graph.edges}
        assert "docker_service.web" in edge_targets

    def test_k8s_service_builds_nodes(self, tmp_path):
        from tmac.graph.service import DiagramService
        from tmac.parsers.kubernetes import KubernetesParser
        k8s_file = tmp_path / "deployment.yaml"
        k8s_file.write_text(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: default\nspec:\n  template:\n    spec:\n      serviceAccountName: app-sa\n      containers:\n        - name: app\n          image: nginx\n"
        )
        sa_file = tmp_path / "sa.yaml"
        sa_file.write_text(
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app-sa\n  namespace: default\n"
        )
        service = DiagramService(parser=KubernetesParser(), iac_format="k8s")
        graph = service.build_graph(str(tmp_path))
        node_ids = {n.id for n in graph.nodes}
        assert "k8s_deployment.default/web" in node_ids
        assert "k8s_service_account.default/app-sa" in node_ids
        # serviceAccountName edge
        edge_targets = {e.target for e in graph.edges}
        assert "k8s_service_account.default/app-sa" in edge_targets
