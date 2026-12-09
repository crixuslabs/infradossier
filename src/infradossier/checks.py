from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from infradossier.catalog import WORKLOAD_KINDS
from infradossier.kubernetes import containers, pod_spec
from infradossier.model import Component, Exposure, Fact, Gap, Severity, State
from infradossier.values import (
    as_bool,
    as_int,
    as_list,
    as_text,
    blocks,
    first_block,
    is_expression,
    literal,
    nested,
    references,
)

SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    2379: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
OPEN_SOURCES = frozenset({"0.0.0.0/0", "::/0", "*", "internet", "any"})
OUTDATED_ELB_POLICIES = frozenset(
    {
        "ELBSecurityPolicy-2015-05",
        "ELBSecurityPolicy-2016-08",
        "ELBSecurityPolicy-TLS-1-0-2015-04",
        "ELBSecurityPolicy-TLS-1-1-2017-01",
        "ELBSecurityPolicy-FS-2018-06",
        "ELBSecurityPolicy-FS-1-1-2019-08",
    }
)
OUTDATED_CLOUDFRONT_PROTOCOLS = frozenset(
    {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
)
SECRET_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|secret|token|private_key|secret_key|api_key)(?:$|_)",
    re.IGNORECASE,
)
ENVIRONMENT_SECRET_NAME = re.compile(
    r"(?:PASSWORD|PASSWD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)", re.IGNORECASE
)
WILDCARD_ACTION = re.compile(r'"?Action"?\s*[:=]\s*\[?\s*"\*"')
WILDCARD_RESOURCE = re.compile(r'"?Resource"?\s*[:=]\s*\[?\s*"\*"')


@dataclass
class Findings:
    exposures: list[Exposure] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)

    def gap(
        self, severity: Severity, code: str, component: Component, **values: Any
    ) -> None:
        self.gaps.append(
            Gap(
                severity=severity,
                code=code,
                component=component.address,
                file=component.file,
                values=tuple(
                    sorted((key, str(value)) for key, value in values.items())
                ),
            )
        )

    def coverage_gap(self, severity: Severity, code: str, **values: Any) -> None:
        self.gaps.append(
            Gap(
                severity=severity,
                code=code,
                component="",
                file="",
                values=tuple(
                    sorted((key, str(value)) for key, value in values.items())
                ),
            )
        )

    def expose(
        self, component: Component, kind: str, ports: str = "", source: str = ""
    ) -> None:
        self.exposures.append(
            Exposure(component.address, component.file, kind, ports, source)
        )


def note(component: Component, key: str, state: State, detail: str = "") -> None:
    component.facts[key] = Fact(state, detail)


def parse_port_range(value: Any) -> tuple[int, int] | None:
    text = as_text(value)
    if text is None:
        return None
    text = text.strip()
    if text == "*":
        return (0, 65535)
    start, separator, end = text.partition("-")
    if separator and start.strip().isdigit() and end.strip().isdigit():
        return (int(start), int(end))
    return (int(text), int(text)) if text.isdigit() else None


def record_ingress(
    findings: Findings,
    component: Component,
    port_range: tuple[int, int] | None,
    protocol: str | None,
    sources: list,
    all_traffic: bool = False,
) -> None:
    open_sources = sorted(
        {
            source
            for source in sources
            if isinstance(source, str) and source.lower() in OPEN_SOURCES
        }
    )
    if not open_sources:
        return
    all_ports = all_traffic or (
        port_range is not None and port_range[0] <= 1 and port_range[1] >= 65535
    )
    if all_ports:
        label = "all"
    elif port_range is None:
        label = "unknown"
    else:
        start, end = port_range
        label = str(start) if start == end else f"{start}-{end}"
        if protocol and protocol not in ("-1", "*", "all"):
            label = f"{label}/{protocol.lower()}"
    findings.expose(component, "ingress-rule", label, ", ".join(open_sources))
    if all_ports:
        findings.gap(Severity.HIGH, "internet-all-ports", component, ports=label)
    elif port_range is not None:
        exposed = [
            f"{port} ({service})"
            for port, service in SENSITIVE_PORTS.items()
            if port_range[0] <= port <= port_range[1]
        ]
        if exposed:
            findings.gap(
                Severity.HIGH,
                "internet-sensitive-port",
                component,
                services=", ".join(exposed),
            )


def aws_port_range(rule: dict) -> tuple[int, int] | None:
    start, end = as_int(rule.get("from_port")), as_int(rule.get("to_port"))
    if start is None or end is None:
        return None
    return (start, end)


def aws_security_group(component: Component, findings: Findings) -> None:
    for rule in blocks(component.attributes, "ingress"):
        protocol = as_text(rule.get("protocol"))
        sources = as_list(rule.get("cidr_blocks")) + as_list(
            rule.get("ipv6_cidr_blocks")
        )
        record_ingress(
            findings,
            component,
            aws_port_range(rule),
            protocol,
            sources,
            protocol == "-1",
        )


def aws_security_group_rule(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    if as_text(attributes.get("type")) != "ingress":
        return
    protocol = as_text(attributes.get("protocol"))
    sources = as_list(attributes.get("cidr_blocks")) + as_list(
        attributes.get("ipv6_cidr_blocks")
    )
    record_ingress(
        findings,
        component,
        aws_port_range(attributes),
        protocol,
        sources,
        protocol == "-1",
    )


def aws_ingress_rule(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    protocol = as_text(attributes.get("ip_protocol"))
    sources = [attributes.get("cidr_ipv4"), attributes.get("cidr_ipv6")]
    record_ingress(
        findings,
        component,
        aws_port_range(attributes),
        protocol,
        sources,
        protocol == "-1",
    )


def boolean_setting(attributes: dict, key: str) -> tuple[bool | None, bool]:
    raw = attributes.get(key)
    return as_bool(raw), is_expression(raw)


def require_enabled(
    component: Component,
    findings: Findings,
    *,
    key: str,
    fact: str,
    severity: Severity,
    code: str,
    unset_means_off: bool = True,
) -> None:
    value, dynamic = boolean_setting(component.attributes, key)
    if value:
        note(component, fact, State.YES)
    elif dynamic:
        note(component, fact, State.UNSET, "expression")
    elif value is False or unset_means_off:
        note(component, fact, State.NO, "" if value is False else "default")
        findings.gap(severity, code, component)
    else:
        note(component, fact, State.UNSET)


def backup_retention(
    component: Component, findings: Findings, days: int | None, dynamic: bool
) -> None:
    if days is None:
        note(
            component,
            "backups",
            State.UNSET,
            "expression" if dynamic else "provider default",
        )
    elif days == 0:
        note(component, "backups", State.NO)
        findings.gap(Severity.HIGH, "backups-disabled", component)
    else:
        note(component, "backups", State.YES, f"{days} days")
        if days < 7:
            findings.gap(Severity.LOW, "short-backup-retention", component, days=days)


def aws_database(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    engine = as_text(attributes.get("engine"))
    if engine:
        note(component, "engine", State.YES, engine)
    require_enabled(
        component,
        findings,
        key="storage_encrypted",
        fact="encryption_at_rest",
        severity=Severity.MEDIUM,
        code="storage-not-encrypted",
    )
    if as_text(attributes.get("kms_key_id")) or is_expression(
        attributes.get("kms_key_id")
    ):
        note(component, "encryption_at_rest", State.YES, "KMS key")
    public, _ = boolean_setting(attributes, "publicly_accessible")
    if public:
        note(component, "public_access", State.YES)
        findings.expose(component, "public-database")
        findings.gap(Severity.HIGH, "public-database", component)
    else:
        note(component, "public_access", State.NO)
    retention = attributes.get("backup_retention_period")
    backup_retention(component, findings, as_int(retention), is_expression(retention))
    require_enabled(
        component,
        findings,
        key="deletion_protection",
        fact="deletion_protection",
        severity=Severity.LOW,
        code="no-deletion-protection",
    )


def aws_dynamodb_table(component: Component, findings: Findings) -> None:
    encryption = first_block(component.attributes, "server_side_encryption")
    customer_key = as_bool(encryption.get("enabled"))
    note(
        component,
        "encryption_at_rest",
        State.YES,
        "customer managed KMS key" if customer_key else "AWS owned key",
    )
    recovery = first_block(component.attributes, "point_in_time_recovery")
    if as_bool(recovery.get("enabled")):
        note(component, "backups", State.YES, "point-in-time recovery")
    else:
        note(component, "backups", State.NO)
        findings.gap(Severity.LOW, "no-point-in-time-recovery", component)


def aws_elasticache(component: Component, findings: Findings) -> None:
    require_enabled(
        component,
        findings,
        key="at_rest_encryption_enabled",
        fact="encryption_at_rest",
        severity=Severity.MEDIUM,
        code="storage-not-encrypted",
    )
    require_enabled(
        component,
        findings,
        key="transit_encryption_enabled",
        fact="encryption_in_transit",
        severity=Severity.MEDIUM,
        code="transit-not-encrypted",
    )


def aws_s3_bucket(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    rule = nested(attributes, "server_side_encryption_configuration", "rule")
    algorithm = as_text(
        nested(rule, "apply_server_side_encryption_by_default", "sse_algorithm")
    )
    detail = "SSE-KMS" if algorithm and "kms" in algorithm else "SSE-S3 (default)"
    note(component, "encryption_at_rest", State.YES, detail)
    acl = as_text(attributes.get("acl"))
    if acl in ("public-read", "public-read-write", "authenticated-read"):
        note(component, "public_access", State.YES, acl)
        findings.gap(Severity.HIGH, "public-bucket", component, grant=acl)


def aws_s3_bucket_acl(component: Component, findings: Findings) -> None:
    acl = as_text(component.attributes.get("acl"))
    if acl in ("public-read", "public-read-write", "authenticated-read"):
        findings.gap(Severity.HIGH, "public-bucket", component, grant=acl)


def aws_ebs_volume(component: Component, findings: Findings) -> None:
    require_enabled(
        component,
        findings,
        key="encrypted",
        fact="encryption_at_rest",
        severity=Severity.LOW,
        code="volume-not-encrypted",
    )


def aws_efs_file_system(component: Component, findings: Findings) -> None:
    require_enabled(
        component,
        findings,
        key="encrypted",
        fact="encryption_at_rest",
        severity=Severity.MEDIUM,
        code="storage-not-encrypted",
    )


def metadata_service(component: Component, findings: Findings) -> None:
    tokens = as_text(
        first_block(component.attributes, "metadata_options").get("http_tokens")
    )
    if tokens == "required":
        note(component, "imdsv2", State.YES)
    else:
        note(component, "imdsv2", State.NO)
        findings.gap(Severity.MEDIUM, "imdsv1-allowed", component)


def aws_instance(component: Component, findings: Findings) -> None:
    if as_bool(component.attributes.get("associate_public_ip_address")):
        findings.expose(component, "public-ip")
    metadata_service(component, findings)
    root_volume = first_block(component.attributes, "root_block_device")
    if as_bool(root_volume.get("encrypted")):
        note(component, "encryption_at_rest", State.YES)
    else:
        note(component, "encryption_at_rest", State.NO, "default")
        findings.gap(Severity.LOW, "volume-not-encrypted", component)


def aws_load_balancer(component: Component, findings: Findings) -> None:
    if not as_bool(component.attributes.get("internal")):
        note(component, "public_access", State.YES)
        findings.expose(component, "public-load-balancer")
    else:
        note(component, "public_access", State.NO)
    logs = first_block(component.attributes, "access_logs")
    if as_bool(logs.get("enabled")):
        note(component, "access_logs", State.YES)
    else:
        note(component, "access_logs", State.NO)
        findings.gap(Severity.LOW, "lb-no-access-logs", component)


def aws_listener(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    protocol = (as_text(attributes.get("protocol")) or "").upper()
    port = as_text(attributes.get("port")) or "?"
    redirects_to_https = any(
        as_text(action.get("type")) == "redirect"
        and (as_text(first_block(action, "redirect").get("protocol")) or "").upper()
        == "HTTPS"
        for action in blocks(attributes, "default_action")
    )
    if protocol == "HTTP" and not redirects_to_https:
        note(component, "encryption_in_transit", State.NO)
        findings.gap(Severity.MEDIUM, "plain-http-listener", component, port=port)
    elif protocol in ("HTTPS", "TLS"):
        note(
            component,
            "encryption_in_transit",
            State.YES,
            as_text(attributes.get("ssl_policy")) or "",
        )
    policy = as_text(attributes.get("ssl_policy"))
    if policy in OUTDATED_ELB_POLICIES:
        findings.gap(Severity.MEDIUM, "outdated-tls-policy", component, policy=policy)


def aws_cloudfront(component: Component, findings: Findings) -> None:
    findings.expose(component, "cdn")
    behaviour = first_block(component.attributes, "default_cache_behavior")
    if as_text(behaviour.get("viewer_protocol_policy")) == "allow-all":
        note(component, "encryption_in_transit", State.NO)
        findings.gap(Severity.MEDIUM, "plain-http-allowed", component)
    certificate = first_block(component.attributes, "viewer_certificate")
    minimum = as_text(certificate.get("minimum_protocol_version"))
    if minimum in OUTDATED_CLOUDFRONT_PROTOCOLS:
        findings.gap(Severity.MEDIUM, "outdated-tls-policy", component, policy=minimum)


def aws_api_gateway(component: Component, findings: Findings) -> None:
    types = as_list(
        first_block(component.attributes, "endpoint_configuration").get("types")
    )
    if "PRIVATE" not in types:
        findings.expose(component, "api-gateway")


def aws_kms_key(component: Component, findings: Findings) -> None:
    require_enabled(
        component,
        findings,
        key="enable_key_rotation",
        fact="key_rotation",
        severity=Severity.LOW,
        code="key-rotation-disabled",
    )


def aws_cloudtrail(component: Component, findings: Findings) -> None:
    multi_region = as_bool(component.attributes.get("is_multi_region_trail"))
    note(component, "multi_region", State.YES if multi_region else State.NO)
    require_enabled(
        component,
        findings,
        key="enable_log_file_validation",
        fact="log_validation",
        severity=Severity.LOW,
        code="trail-without-log-validation",
    )


def aws_iam_inline_policy(component: Component, findings: Findings) -> None:
    policy = component.attributes.get("policy")
    text = policy if isinstance(policy, str) else str(policy)
    if WILDCARD_ACTION.search(text) and WILDCARD_RESOURCE.search(text):
        findings.gap(Severity.HIGH, "wildcard-admin-policy", component)


def aws_iam_attachment(component: Component, findings: Findings) -> None:
    arn = as_text(component.attributes.get("policy_arn")) or ""
    if arn.endswith(":policy/AdministratorAccess"):
        findings.gap(Severity.MEDIUM, "administrator-access-attached", component)


def long_lived_key(component: Component, findings: Findings) -> None:
    findings.gap(Severity.MEDIUM, "long-lived-access-key", component)


def aws_ssm_parameter(component: Component, findings: Findings) -> None:
    name = as_text(component.attributes.get("name")) or component.name
    kind = as_text(component.attributes.get("type")) or ""
    if kind != "SecureString" and SECRET_NAME.search(name.replace("/", "_")):
        findings.gap(Severity.MEDIUM, "plaintext-parameter", component)


def tls_private_key(component: Component, findings: Findings) -> None:
    findings.gap(Severity.MEDIUM, "private-key-in-state", component)


def hardcoded_secrets(component: Component, findings: Findings) -> None:
    for key, value in component.attributes.items():
        if not SECRET_NAME.search(key):
            continue
        text = literal(value)
        if isinstance(text, str) and text.strip():
            findings.gap(Severity.HIGH, "hardcoded-secret", component, attribute=key)


def azure_security_rule(component: Component, findings: Findings, rule: dict) -> None:
    direction = (as_text(rule.get("direction")) or "").lower()
    access = (as_text(rule.get("access")) or "").lower()
    if direction != "inbound" or access != "allow":
        return
    sources = as_list(rule.get("source_address_prefix")) + as_list(
        rule.get("source_address_prefixes")
    )
    port_values = as_list(rule.get("destination_port_range")) + as_list(
        rule.get("destination_port_ranges")
    )
    protocol = as_text(rule.get("protocol"))
    for port_value in port_values or [None]:
        record_ingress(
            findings, component, parse_port_range(port_value), protocol, sources
        )


def azure_network_security_group(component: Component, findings: Findings) -> None:
    for rule in blocks(component.attributes, "security_rule"):
        azure_security_rule(component, findings, rule)


def azure_network_security_rule(component: Component, findings: Findings) -> None:
    azure_security_rule(component, findings, component.attributes)


def azure_storage_account(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    customer_key = bool(first_block(attributes, "customer_managed_key"))
    note(
        component,
        "encryption_at_rest",
        State.YES,
        "customer managed key" if customer_key else "Microsoft managed keys",
    )
    minimum = as_text(attributes.get("min_tls_version"))
    if minimum in ("TLS1_0", "TLS1_1"):
        findings.gap(Severity.MEDIUM, "outdated-tls-policy", component, policy=minimum)
    https_only = attributes.get(
        "https_traffic_only_enabled", attributes.get("enable_https_traffic_only")
    )
    if as_bool(https_only) is False:
        note(component, "encryption_in_transit", State.NO)
        findings.gap(Severity.HIGH, "plain-http-allowed", component)
    else:
        note(component, "encryption_in_transit", State.YES)
    public_blobs = attributes.get(
        "allow_nested_items_to_be_public", attributes.get("allow_blob_public_access")
    )
    if as_bool(public_blobs):
        findings.gap(Severity.MEDIUM, "public-blob-access", component)
    public_network = as_bool(attributes.get("public_network_access_enabled"))
    note(component, "public_access", State.NO if public_network is False else State.YES)


def azure_sql_server(component: Component, findings: Findings) -> None:
    public, dynamic = boolean_setting(
        component.attributes, "public_network_access_enabled"
    )
    if public is False:
        note(component, "public_access", State.NO)
    elif not dynamic:
        note(component, "public_access", State.YES, "" if public else "default")
        findings.gap(Severity.MEDIUM, "public-network-access", component)
    minimum = as_text(component.attributes.get("minimum_tls_version"))
    if minimum in ("1.0", "1.1"):
        findings.gap(Severity.MEDIUM, "outdated-tls-policy", component, policy=minimum)


def azure_flexible_server(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    note(component, "encryption_at_rest", State.YES, "service managed")
    if as_bool(attributes.get("public_network_access_enabled")):
        note(component, "public_access", State.YES)
        findings.gap(Severity.MEDIUM, "public-network-access", component)
    retention = attributes.get("backup_retention_days")
    backup_retention(component, findings, as_int(retention), is_expression(retention))


def azure_key_vault(component: Component, findings: Findings) -> None:
    require_enabled(
        component,
        findings,
        key="purge_protection_enabled",
        fact="purge_protection",
        severity=Severity.LOW,
        code="no-purge-protection",
    )


def azure_linux_virtual_machine(component: Component, findings: Findings) -> None:
    if as_bool(component.attributes.get("disable_password_authentication")) is False:
        findings.gap(Severity.LOW, "password-login-enabled", component)


def public_ip(component: Component, findings: Findings) -> None:
    findings.expose(component, "public-ip")


def azure_kubernetes_cluster(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    private = as_bool(attributes.get("private_cluster_enabled"))
    ranges = as_list(
        first_block(attributes, "api_server_access_profile").get("authorized_ip_ranges")
    )
    if not private and not ranges:
        findings.gap(Severity.MEDIUM, "public-kubernetes-api", component)
    if as_bool(attributes.get("role_based_access_control_enabled")) is False:
        findings.gap(Severity.HIGH, "kubernetes-rbac-disabled", component)


def gcp_firewall(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    if (as_text(attributes.get("direction")) or "INGRESS").upper() != "INGRESS":
        return
    sources = as_list(attributes.get("source_ranges"))
    for rule in blocks(attributes, "allow"):
        protocol = as_text(rule.get("protocol"))
        ports = as_list(rule.get("ports"))
        if protocol == "all" or not ports:
            record_ingress(
                findings, component, (0, 65535), protocol, sources, protocol == "all"
            )
            continue
        for port in ports:
            record_ingress(
                findings, component, parse_port_range(port), protocol, sources
            )


def gcp_storage_bucket(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    key_name = as_text(
        first_block(attributes, "encryption").get("default_kms_key_name")
    )
    note(
        component,
        "encryption_at_rest",
        State.YES,
        "Cloud KMS key" if key_name else "Google managed keys",
    )
    if as_bool(attributes.get("uniform_bucket_level_access")):
        note(component, "uniform_access", State.YES)
    else:
        findings.gap(Severity.LOW, "bucket-acls-enabled", component)


def gcp_bucket_iam(component: Component, findings: Findings) -> None:
    members = as_list(component.attributes.get("member")) + as_list(
        component.attributes.get("members")
    )
    public = [
        member for member in members if member in ("allUsers", "allAuthenticatedUsers")
    ]
    if public:
        findings.gap(Severity.HIGH, "public-bucket", component, grant=", ".join(public))


def gcp_sql_instance(component: Component, findings: Findings) -> None:
    settings = first_block(component.attributes, "settings")
    note(component, "encryption_at_rest", State.YES, "Google managed keys")
    ip_configuration = first_block(settings, "ip_configuration")
    networks = [
        as_text(network.get("value"))
        for network in blocks(ip_configuration, "authorized_networks")
    ]
    if as_bool(ip_configuration.get("ipv4_enabled")) and "0.0.0.0/0" in networks:
        note(component, "public_access", State.YES)
        findings.expose(component, "public-database", source="0.0.0.0/0")
        findings.gap(Severity.HIGH, "public-database", component)
    ssl_mode = as_text(ip_configuration.get("ssl_mode"))
    if as_bool(ip_configuration.get("require_ssl")) or ssl_mode in (
        "ENCRYPTED_ONLY",
        "TRUSTED_CLIENT_CERTIFICATE_REQUIRED",
    ):
        note(component, "encryption_in_transit", State.YES)
    else:
        note(component, "encryption_in_transit", State.NO)
        findings.gap(Severity.LOW, "database-tls-not-enforced", component)
    backups = as_bool(first_block(settings, "backup_configuration").get("enabled"))
    if backups is False:
        note(component, "backups", State.NO)
        findings.gap(Severity.MEDIUM, "backups-disabled", component)
    elif backups:
        note(component, "backups", State.YES)
    if as_bool(component.attributes.get("deletion_protection")) is False:
        findings.gap(Severity.LOW, "no-deletion-protection", component)


def gcp_compute_instance(component: Component, findings: Findings) -> None:
    for interface in blocks(component.attributes, "network_interface"):
        if blocks(interface, "access_config"):
            findings.expose(component, "public-ip")
            break


def gcp_container_cluster(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    private_endpoint = as_bool(
        first_block(attributes, "private_cluster_config").get("enable_private_endpoint")
    )
    if not private_endpoint and not blocks(
        attributes, "master_authorized_networks_config"
    ):
        findings.gap(Severity.MEDIUM, "public-kubernetes-api", component)
    if as_bool(attributes.get("enable_legacy_abac")):
        findings.gap(Severity.HIGH, "kubernetes-rbac-disabled", component)


def gcp_kms_key(component: Component, findings: Findings) -> None:
    period = as_text(component.attributes.get("rotation_period"))
    if period:
        note(component, "key_rotation", State.YES, period)
    else:
        note(component, "key_rotation", State.NO)
        findings.gap(Severity.LOW, "key-rotation-disabled", component)


def is_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    name = image.rsplit("/", 1)[-1]
    return ":" not in name or name.endswith(":latest")


def kubernetes_workload(component: Component, findings: Findings) -> None:
    spec = pod_spec(component.attributes)
    items = containers(spec)
    images = [as_text(item.get("image")) or "?" for item in items]
    note(component, "images", State.YES, ", ".join(images))
    replicas = as_int(nested(component.attributes, "spec", "replicas"))
    if replicas is not None:
        note(component, "replicas", State.YES, str(replicas))
    if any(spec.get(key) is True for key in ("hostNetwork", "hostPID", "hostIPC")):
        findings.gap(Severity.HIGH, "host-namespace", component)
    volumes = [
        volume for volume in spec.get("volumes") or [] if isinstance(volume, dict)
    ]
    if any("hostPath" in volume for volume in volumes):
        findings.gap(Severity.MEDIUM, "host-path-volume", component)
    privileged = [
        str(item.get("name", "?"))
        for item in items
        if (item.get("securityContext") or {}).get("privileged") is True
    ]
    note(component, "privileged", State.YES if privileged else State.NO)
    if privileged:
        findings.gap(
            Severity.HIGH,
            "privileged-container",
            component,
            containers=", ".join(privileged),
        )
    pod_non_root = (spec.get("securityContext") or {}).get("runAsNonRoot") is True
    containers_non_root = bool(items) and all(
        (item.get("securityContext") or {}).get("runAsNonRoot") is True
        for item in items
    )
    if pod_non_root or containers_non_root:
        note(component, "runs_as_non_root", State.YES)
    else:
        note(component, "runs_as_non_root", State.NO)
        findings.gap(Severity.LOW, "may-run-as-root", component)
    unpinned = [image for image in images if is_unpinned(image)]
    if unpinned:
        findings.gap(
            Severity.LOW, "unpinned-image", component, images=", ".join(unpinned)
        )
    unlimited = [
        str(item.get("name", "?"))
        for item in items
        if not (item.get("resources") or {}).get("limits")
    ]
    note(component, "resource_limits", State.NO if unlimited else State.YES)
    if unlimited:
        findings.gap(
            Severity.LOW,
            "no-resource-limits",
            component,
            containers=", ".join(unlimited),
        )
    for item in items:
        for variable in item.get("env") or []:
            if not isinstance(variable, dict):
                continue
            name = str(variable.get("name", ""))
            value = variable.get("value")
            if (
                ENVIRONMENT_SECRET_NAME.search(name)
                and isinstance(value, str)
                and value
            ):
                findings.gap(
                    Severity.HIGH, "secret-in-environment", component, variable=name
                )


def kubernetes_service(component: Component, findings: Findings) -> None:
    spec = component.attributes.get("spec") or {}
    kind = spec.get("type", "ClusterIP")
    ports = ", ".join(
        f"{port.get('port')}/{port.get('protocol', 'TCP')}"
        for port in spec.get("ports") or []
        if isinstance(port, dict)
    )
    if kind == "LoadBalancer":
        findings.expose(component, "load-balancer-service", ports)
    elif kind == "NodePort":
        findings.expose(component, "node-port-service", ports)


def kubernetes_ingress(component: Component, findings: Findings) -> None:
    spec = component.attributes.get("spec") or {}
    hosts = [
        str(rule.get("host", "*"))
        for rule in spec.get("rules") or []
        if isinstance(rule, dict)
    ]
    tls = spec.get("tls") or []
    findings.expose(
        component, "ingress", "443" if tls else "80", ", ".join(hosts) or "*"
    )
    if not tls:
        note(component, "encryption_in_transit", State.NO)
        findings.gap(Severity.MEDIUM, "ingress-without-tls", component)
    else:
        note(component, "encryption_in_transit", State.YES)


def kubernetes_secret(component: Component, findings: Findings) -> None:
    attributes = component.attributes
    if attributes.get("data") or attributes.get("stringData"):
        findings.gap(Severity.MEDIUM, "secret-in-manifest", component)


def kubernetes_binding(component: Component, findings: Findings) -> None:
    role = component.attributes.get("roleRef") or {}
    if role.get("name") == "cluster-admin":
        findings.gap(Severity.HIGH, "cluster-admin-binding", component)


Handler = Callable[[Component, Findings], None]

TERRAFORM_HANDLERS: dict[str, Handler] = {
    "aws_security_group": aws_security_group,
    "aws_security_group_rule": aws_security_group_rule,
    "aws_vpc_security_group_ingress_rule": aws_ingress_rule,
    "aws_db_instance": aws_database,
    "aws_rds_cluster": aws_database,
    "aws_dynamodb_table": aws_dynamodb_table,
    "aws_elasticache_replication_group": aws_elasticache,
    "aws_s3_bucket": aws_s3_bucket,
    "aws_s3_bucket_acl": aws_s3_bucket_acl,
    "aws_ebs_volume": aws_ebs_volume,
    "aws_efs_file_system": aws_efs_file_system,
    "aws_instance": aws_instance,
    "aws_launch_template": metadata_service,
    "aws_lb": aws_load_balancer,
    "aws_alb": aws_load_balancer,
    "aws_elb": aws_load_balancer,
    "aws_lb_listener": aws_listener,
    "aws_alb_listener": aws_listener,
    "aws_cloudfront_distribution": aws_cloudfront,
    "aws_api_gateway_rest_api": aws_api_gateway,
    "aws_apigatewayv2_api": aws_api_gateway,
    "aws_kms_key": aws_kms_key,
    "aws_cloudtrail": aws_cloudtrail,
    "aws_iam_policy": aws_iam_inline_policy,
    "aws_iam_role_policy": aws_iam_inline_policy,
    "aws_iam_user_policy": aws_iam_inline_policy,
    "aws_iam_group_policy": aws_iam_inline_policy,
    "aws_iam_role_policy_attachment": aws_iam_attachment,
    "aws_iam_user_policy_attachment": aws_iam_attachment,
    "aws_iam_group_policy_attachment": aws_iam_attachment,
    "aws_iam_access_key": long_lived_key,
    "aws_ssm_parameter": aws_ssm_parameter,
    "aws_eip": public_ip,
    "tls_private_key": tls_private_key,
    "azurerm_network_security_group": azure_network_security_group,
    "azurerm_network_security_rule": azure_network_security_rule,
    "azurerm_storage_account": azure_storage_account,
    "azurerm_mssql_server": azure_sql_server,
    "azurerm_postgresql_flexible_server": azure_flexible_server,
    "azurerm_mysql_flexible_server": azure_flexible_server,
    "azurerm_key_vault": azure_key_vault,
    "azurerm_linux_virtual_machine": azure_linux_virtual_machine,
    "azurerm_public_ip": public_ip,
    "azurerm_kubernetes_cluster": azure_kubernetes_cluster,
    "google_compute_firewall": gcp_firewall,
    "google_storage_bucket": gcp_storage_bucket,
    "google_storage_bucket_iam_member": gcp_bucket_iam,
    "google_storage_bucket_iam_binding": gcp_bucket_iam,
    "google_sql_database_instance": gcp_sql_instance,
    "google_compute_instance": gcp_compute_instance,
    "google_compute_address": public_ip,
    "google_container_cluster": gcp_container_cluster,
    "google_kms_crypto_key": gcp_kms_key,
    "google_service_account_key": long_lived_key,
}

KUBERNETES_HANDLERS: dict[str, Handler] = {
    "Service": kubernetes_service,
    "Ingress": kubernetes_ingress,
    "Secret": kubernetes_secret,
    "ClusterRoleBinding": kubernetes_binding,
    "RoleBinding": kubernetes_binding,
}


def points_to(value: Any, resource_type: str, target: Component) -> bool:
    if references(value, resource_type, target.name):
        return True
    own_name = as_text(target.attributes.get("bucket"))
    return own_name is not None and as_text(value) == own_name


def link_s3_buckets(components: list[Component], findings: Findings) -> None:
    by_kind: dict[str, list[Component]] = defaultdict(list)
    for component in components:
        by_kind[component.kind].append(component)

    def configured(kind: str, bucket: Component) -> list[Component]:
        return [
            other
            for other in by_kind[kind]
            if points_to(other.attributes.get("bucket"), "aws_s3_bucket", bucket)
        ]

    for bucket in by_kind["aws_s3_bucket"]:
        if configured("aws_s3_bucket_public_access_block", bucket):
            note(bucket, "public_access_block", State.YES)
        else:
            note(bucket, "public_access_block", State.NO)
            findings.gap(Severity.LOW, "s3-no-public-access-block", bucket)
        versioning_resources = configured("aws_s3_bucket_versioning", bucket)
        inline_versioning = as_bool(
            first_block(bucket.attributes, "versioning").get("enabled")
        )
        resource_versioning = any(
            as_text(
                first_block(item.attributes, "versioning_configuration").get("status")
            )
            == "Enabled"
            for item in versioning_resources
        )
        note(
            bucket,
            "versioning",
            State.YES if inline_versioning or resource_versioning else State.NO,
        )
        logging = blocks(bucket.attributes, "logging") or configured(
            "aws_s3_bucket_logging", bucket
        )
        note(bucket, "access_logs", State.YES if logging else State.NO)
        for encryption in configured(
            "aws_s3_bucket_server_side_encryption_configuration", bucket
        ):
            rule = first_block(encryption.attributes, "rule")
            algorithm = as_text(
                nested(rule, "apply_server_side_encryption_by_default", "sse_algorithm")
            )
            if algorithm and "kms" in algorithm:
                note(bucket, "encryption_at_rest", State.YES, "SSE-KMS")


def coverage_gaps(components: list[Component], findings: Findings) -> None:
    kinds = {component.kind for component in components}
    providers = {component.provider for component in components}
    if "aws" in providers and "aws_cloudtrail" not in kinds:
        findings.coverage_gap(Severity.MEDIUM, "no-audit-trail")
    if "aws_vpc" in kinds and "aws_flow_log" not in kinds:
        findings.coverage_gap(Severity.LOW, "no-flow-logs")
    if "azure" in providers and "azurerm_monitor_diagnostic_setting" not in kinds:
        findings.coverage_gap(Severity.LOW, "no-diagnostic-settings")
    if "gcp" in providers and "google_project_iam_audit_config" not in kinds:
        findings.coverage_gap(Severity.LOW, "no-data-access-audit-logs")
    workload_namespaces = {
        component.namespace
        for component in components
        if component.source == "kubernetes" and component.kind in WORKLOAD_KINDS
    }
    protected_namespaces = {
        component.namespace
        for component in components
        if component.source == "kubernetes" and component.kind == "NetworkPolicy"
    }
    for namespace in sorted(
        name for name in workload_namespaces - protected_namespaces if name
    ):
        findings.coverage_gap(Severity.MEDIUM, "no-network-policy", namespace=namespace)
    modules = [component for component in components if component.kind == "module"]
    if modules:
        findings.coverage_gap(
            Severity.LOW, "module-contents-not-shown", count=len(modules)
        )


def analyze(components: list[Component]) -> Findings:
    findings = Findings()
    for component in components:
        if component.source == "terraform":
            hardcoded_secrets(component, findings)
            handler = TERRAFORM_HANDLERS.get(component.kind)
        elif component.kind in WORKLOAD_KINDS:
            handler = kubernetes_workload
        else:
            handler = KUBERNETES_HANDLERS.get(component.kind)
        if handler is not None:
            handler(component, findings)
    link_s3_buckets(components, findings)
    coverage_gaps(components, findings)
    findings.gaps.sort(key=lambda gap: (gap.severity.rank, gap.component, gap.code))
    return findings
