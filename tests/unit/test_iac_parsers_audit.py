"""Regression tests from the cfn / k8s / compose audit."""

import pytest

from tmac.parsers.cloudformation import CloudFormationParser as C
from tmac.parsers.compose import DockerComposeParser as D
from tmac.parsers.kubernetes import KubernetesParser as K
from tmac.scanner import Scanner

_DEFAULT_NAMES = {K: "a.yaml", D: "docker-compose.yml", C: "t.yaml"}
CASES = []


def has(label, parser, content, rule, expected, name=None):
    CASES.append(pytest.param(parser, content, rule, expected, name, id=label))


# ---- k8s
def wl(kind, podspec): return f"apiVersion: apps/v1\nkind: {kind}\nmetadata: {{name: w, namespace: x}}\nspec:\n  template:\n    spec: {podspec}\n"
has("k8s statefulset hostNetwork", K, wl("StatefulSet","{hostNetwork: true, containers: [{name: c, image: a:1}]}"), "POD-011", True)
has("k8s daemonset docker.sock", K, wl("DaemonSet","{volumes: [{name: s, hostPath: {path: /var/run/docker.sock}}], containers: [{name: c, image: a:1}]}"), "POD-091", True)
dep=lambda cs: wl("Deployment", f"{{containers: {cs}}}")
has("k8s 2nd container without limits", K, dep("[{name: a, image: a:1, resources: {limits: {cpu: 1}}}, {name: b, image: b:1}]"), "POD-051", True)
has("k8s 2nd container without drop", K, dep("[{name: a, image: a:1, securityContext: {capabilities: {drop: [ALL]}}}, {name: b, image: b:1}]"), "POD-084", True)
has("k8s no initContainers no INIT-006", K, dep("[{name: a, image: a:1}]"), "INIT-006", False)
has("k8s runAsNonRoot per container", K, dep("[{name: a, image: a:1, securityContext: {runAsNonRoot: true}}]"), "POD-023", False)
has("k8s seccomp per container", K, dep("[{name: a, image: a:1, securityContext: {seccompProfile: {type: RuntimeDefault}}}]"), "POD-081", False)
has("k8s kind List", K, "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata: {name: p}\n  spec: {hostNetwork: true}\n", "POD-010", True)
has("k8s comment ignore 4-space indent", K, "# tmac:ignore[TMAC-K8S-POD-010]\napiVersion: v1\nkind: Pod\nmetadata:\n    name: p\nspec:\n    hostNetwork: true\n", "POD-010", False)
has("k8s ignore not bleeding past '--- # x'", K, "# tmac:ignore\napiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec: {}\n--- # next\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\nspec: {hostNetwork: true}\n", "POD-010", True)
# ---- compose
S=lambda body: "services:\n  web:\n" + "".join(f"    {l}\n" for l in body.split("\n"))
has("dc long-form docker.sock volume", D, S("image: a:1\nvolumes:\n- type: bind\n  source: /var/run/docker.sock\n  target: /var/run/docker.sock"), "VOL-001", True)
has("dc override file scanned", D, S("privileged: true"), "PRIV-001", True, "docker-compose.prod.yml")
has("dc override file no absence noise", D, S("ports: ['127.0.0.1:1:1']"), "RES-001", False, "docker-compose.override.yml")
has("dc user: 0", D, S("image: a:1\nuser: 0"), "PRIV-003", True)
has('dc privileged: "true"', D, S('image: a:1\nprivileged: "true"'), "PRIV-001", True)
has("dc ${VAR} secret is not hardcoded", D, S("image: a:1\nenvironment:\n  DB_PASSWORD: ${DB_PASSWORD}"), "SEC-001", False)
has("dc pass-through env is not hardcoded", D, S("image: a:1\nenvironment:\n  DB_PASSWORD:"), "SEC-001", False)
has("dc ${VAR:-default} is hardcoded", D, S("image: a:1\nenvironment:\n- DB_PASSWORD=${P:-hunter2}"), "SEC-001", True)
has("dc long-form redis port", D, S("image: a:1\nports:\n- {target: 6379, published: 6379}"), "NET-003", True)
has("dc long-form localhost", D, S("image: a:1\nports:\n- {target: 80, published: 8080, host_ip: 127.0.0.1}"), "NET-001", False)
has("dc localhost db not public", D, S("image: a:1\nports: ['127.0.0.1:5432:5432']"), "NET-003", False)
has("dc ${PORT:-22} port", D, S("image: a:1\nports: ['${P:-22}:22']"), "NET-001", True)
has("dc deploy limits satisfy mem_limit", D, S("image: a:1\ndeploy: {resources: {limits: {memory: 1g, cpus: '1'}}}"), "RES-001", False)
has("dc mem_limit satisfies deploy limits", D, S("image: a:1\nmem_limit: 1g"), "RES-003", False)
has("dc env_file long form", D, S("image: a:1\nenv_file:\n- path: .env"), "SEC-003", True)
has("dc ignore with 4-space indent", D, "services:\n    # tmac:ignore[TMAC-DC-PRIV-001]\n    web:\n        image: a:1\n        privileged: true\n", "PRIV-001", False)
# ---- cfn
def R(t, p): return f"Resources:\n  R:\n    Type: AWS::{t}\n    Properties: {p}\n"
sg=lambda rule: R("EC2::SecurityGroup", f"{{SecurityGroupIngress: [{rule}]}}")
has("cfn SG all traffic", C, sg("{IpProtocol: '-1', CidrIp: 0.0.0.0/0}"), "SG-001", True)
has("cfn SG port range", C, sg("{IpProtocol: tcp, FromPort: 0, ToPort: 65535, CidrIp: 0.0.0.0/0}"), "SG-002", True)
has("cfn SG IPv6", C, sg("{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIpv6: '::/0'}"), "SG-001", True)
has("cfn SG internal range stays ok", C, sg("{IpProtocol: tcp, FromPort: 0, ToPort: 65535, CidrIp: 10.0.0.0/8}"), "SG-001", False)
has("cfn standalone ingress resource", C, "Resources:\n  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties: {GroupDescription: d}\n  I:\n    Type: AWS::EC2::SecurityGroupIngress\n    Properties: {GroupId: !Ref G, IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}\n", "SG-001", True)
has("cfn Deny TLS queue policy", C, R("SQS::QueuePolicy", "{PolicyDocument: {Statement: [{Effect: Deny, Principal: '*', Action: 'sqs:*', Resource: '*'}]}}"), "SQSP-001", False)
has("cfn NoValue is absent", C, R("SQS::Queue", "{KmsMasterKeyId: !Ref 'AWS::NoValue'}"), "SQS-001", True)
has("cfn boolean string", C, R("EKS::Cluster", "{ResourcesVpcConfig: {EndpointPublicAccess: 'false'}}"), "EKS-001", False)
has("cfn 2nd container without logs", C, R("ECS::TaskDefinition", "{ContainerDefinitions: [{Name: a, LogConfiguration: {LogDriver: x}}, {Name: b}]}"), "ECS-003", True)
has("cfn 2nd container writable fs", C, R("ECS::TaskDefinition", "{ContainerDefinitions: [{Name: a, ReadonlyRootFilesystem: true}, {Name: b}]}"), "ECS-002", True)
has("cfn secrets-manager env var", C, R("CodeBuild::Project", "{Environment: {EnvironmentVariables: [{Name: DB_PASSWORD, Type: SECRETS_MANAGER, Value: x}]}}"), "CB-002", False)

@pytest.mark.parametrize("parser,content,rule,expected,name", CASES)
def test_rule_outcome(tmp_path, parser, content, rule, expected, name):
    (tmp_path / (name or _DEFAULT_NAMES[parser])).write_text(content)
    result = Scanner(parser()).run_scan(str(tmp_path), config={})
    assert not result.issues
    assert (rule in {f.rule_id.split("-", 2)[2] for f in result.findings}) is expected


def test_suppression_applies_to_its_own_document_only(tmp_path):
    deployment = (
        "# tmac:ignore[TMAC-K8S-POD-011]\napiVersion: apps/v1\nkind: Deployment\n"
        "metadata:\n  name: web\nspec:\n  template:\n    spec: {hostNetwork: true}\n"
    )
    service = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec: {type: NodePort}\n"
    (tmp_path / "a.yaml").write_text(deployment + "---\n" + service)

    findings = Scanner(K()).run_scan(str(tmp_path), config={}).findings
    rule_ids = {f.rule_id for f in findings}

    assert "TMAC-K8S-POD-011" not in rule_ids and "TMAC-K8S-SVC-002" in rule_ids
    assert {f.line_number for f in findings if f.resource_type == "k8s_deployment"} == {5}
