from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from infradossier.cli import main
from infradossier.dossier import build_dossier
from infradossier.i18n import _TEXT
from infradossier.model import Category, Dossier, Severity, State
from infradossier.render import render_json, render_markdown

FIXTURES = Path(__file__).parent / "fixtures"


def dossier_for(name: str) -> Dossier:
    return build_dossier([FIXTURES / name], name)


def gap_codes(dossier: Dossier, component: str) -> set[str]:
    return {gap.code for gap in dossier.gaps if gap.component == component}


def component(dossier: Dossier, address: str):
    return next(item for item in dossier.components if item.address == address)


def test_terraform_resources_and_modules_are_inventoried():
    dossier = dossier_for("aws")
    addresses = {item.address for item in dossier.components}
    assert "aws_db_instance.orders" in addresses
    assert "module.network" in addresses
    assert component(dossier, "aws_db_instance.orders").category == Category.DATABASE
    assert component(dossier, "aws_security_group.web").provider == "aws"
    assert dossier.files[0].path == "main.tf"


def test_aws_findings():
    dossier = dossier_for("aws")
    assert gap_codes(dossier, "aws_security_group.web") == {"internet-sensitive-port"}
    assert gap_codes(dossier, "aws_db_instance.orders") == {
        "hardcoded-secret",
        "storage-not-encrypted",
        "public-database",
        "short-backup-retention",
        "no-deletion-protection",
    }
    assert gap_codes(dossier, "aws_s3_bucket.exports") == {"s3-no-public-access-block"}
    assert gap_codes(dossier, "aws_s3_bucket.invoices") == set()
    assert gap_codes(dossier, "aws_lb_listener.http") == {"plain-http-listener"}
    assert gap_codes(dossier, "aws_instance.bastion") == {
        "imdsv1-allowed",
        "volume-not-encrypted",
    }
    assert gap_codes(dossier, "aws_iam_policy.everything") == {"wildcard-admin-policy"}
    assert gap_codes(dossier, "aws_kms_key.data") == set()
    assert gap_codes(dossier, "") == {
        "no-audit-trail",
        "no-flow-logs",
        "module-contents-not-shown",
    }
    ssh = next(gap for gap in dossier.gaps if gap.code == "internet-sensitive-port")
    assert ssh.severity == Severity.HIGH
    assert ssh.parameters == {"services": "22 (SSH)"}


def test_aws_exposures():
    dossier = dossier_for("aws")
    exposures = {(item.component, item.kind, item.ports) for item in dossier.exposures}
    assert ("aws_security_group.web", "ingress-rule", "443/tcp") in exposures
    assert ("aws_security_group.web", "ingress-rule", "22/tcp") in exposures
    assert ("aws_db_instance.orders", "public-database", "") in exposures
    assert ("aws_lb.public", "public-load-balancer", "") in exposures
    assert ("aws_instance.bastion", "public-ip", "") in exposures


def test_aws_facts():
    dossier = dossier_for("aws")
    database = component(dossier, "aws_db_instance.orders")
    assert database.facts["backups"].state == State.YES
    assert database.facts["backups"].detail == "3 days"
    assert database.facts["encryption_at_rest"].state == State.NO
    invoices = component(dossier, "aws_s3_bucket.invoices")
    assert invoices.facts["public_access_block"].state == State.YES


def test_azure_findings():
    dossier = dossier_for("azure")
    assert gap_codes(dossier, "azurerm_network_security_group.app") == {
        "internet-sensitive-port"
    }
    assert gap_codes(dossier, "azurerm_storage_account.files") == {
        "outdated-tls-policy",
        "public-blob-access",
    }
    assert gap_codes(dossier, "azurerm_mssql_server.sales") == {"public-network-access"}
    assert gap_codes(dossier, "azurerm_key_vault.main") == {"no-purge-protection"}
    assert gap_codes(dossier, "") == {"no-diagnostic-settings"}


def test_gcp_findings():
    dossier = dossier_for("gcp")
    assert gap_codes(dossier, "google_compute_firewall.ssh") == {
        "internet-sensitive-port"
    }
    assert gap_codes(dossier, "google_sql_database_instance.main") == {
        "public-database",
        "database-tls-not-enforced",
        "backups-disabled",
    }
    assert gap_codes(dossier, "google_storage_bucket.reports") == {
        "bucket-acls-enabled"
    }
    assert gap_codes(dossier, "google_storage_bucket_iam_member.public") == {
        "public-bucket"
    }
    ports = {item.ports for item in dossier.exposures if item.kind == "ingress-rule"}
    assert ports == {"22/tcp", "8000-8100/tcp"}


def test_kubernetes_findings():
    dossier = dossier_for("kubernetes")
    assert gap_codes(dossier, "shop/Deployment/api") == {
        "privileged-container",
        "secret-in-environment",
        "may-run-as-root",
        "unpinned-image",
        "no-resource-limits",
    }
    assert gap_codes(dossier, "jobs/Deployment/worker") == set()
    assert gap_codes(dossier, "shop/Ingress/web") == {"ingress-without-tls"}
    assert gap_codes(dossier, "shop/Secret/api-credentials") == {"secret-in-manifest"}
    no_policy = [gap for gap in dossier.gaps if gap.code == "no-network-policy"]
    assert [gap.parameters for gap in no_policy] == [{"namespace": "shop"}]
    kinds = {(item.component, item.kind) for item in dossier.exposures}
    assert ("shop/Service/api", "load-balancer-service") in kinds
    assert ("shop/Ingress/web", "ingress") in kinds


def test_plan_files_include_module_resources_and_skip_data_sources():
    dossier = dossier_for("plan")
    addresses = [item.address for item in dossier.components]
    assert addresses == ["aws_s3_bucket.logs", "module.db.aws_db_instance.this[0]"]
    assert gap_codes(dossier, "module.db.aws_db_instance.this[0]") == set()
    database = component(dossier, "module.db.aws_db_instance.this[0]")
    assert database.facts["backups"].detail == "14 days"


def test_unreadable_files_are_reported_not_fatal(tmp_path):
    (tmp_path / "broken.tf").write_text('resource "aws_s3_bucket" {', encoding="utf-8")
    (tmp_path / "ok.tf").write_text(
        'resource "aws_s3_bucket" "fine" {\n  bucket = "fine"\n}\n', encoding="utf-8"
    )
    dossier = build_dossier([tmp_path], "mixed")
    assert [path for path, _ in dossier.skipped] == ["broken.tf"]
    assert [item.address for item in dossier.components] == ["aws_s3_bucket.fine"]


def test_every_english_text_has_a_hungarian_translation():
    assert set(_TEXT["en"]) == set(_TEXT["hu"])


@pytest.mark.parametrize("language", ["en", "hu"])
def test_markdown_lists_every_gap_in_the_chosen_language(language):
    dossier = dossier_for("aws")
    rendered = render_markdown(dossier, language, date(2026, 12, 8))
    heading = {"en": "## 8. Items to review", "hu": "## 8. Ellenőrizendő tételek"}[
        language
    ]
    assert heading in rendered
    assert "2026-12-08" in rendered
    review = rendered.split(heading, 1)[1]
    gap_rows = [line for line in review.splitlines() if line.startswith("| ")]
    assert len(gap_rows) == len(dossier.gaps) + 2
    assert "{" not in review


def test_json_output_is_machine_readable():
    dossier = dossier_for("gcp")
    document = json.loads(render_json(dossier, date(2026, 12, 8)))
    assert document["tool"]["name"] == "infradossier"
    assert {gap["code"] for gap in document["gaps"]} >= {
        "public-database",
        "public-bucket",
    }
    assert all(gap["message"] for gap in document["gaps"])


def test_cli_exit_codes(tmp_path, capsys):
    output = tmp_path / "dossier.md"
    status = main([str(FIXTURES / "aws"), "--output", str(output), "--fail-on", "high"])
    assert status == 1
    assert output.read_text(encoding="utf-8").startswith("# System documentation: aws")
    assert main([str(FIXTURES / "plan"), "--format", "json", "--fail-on", "high"]) == 0
    assert json.loads(capsys.readouterr().out)["title"] == "plan"
    assert main([str(tmp_path / "missing")]) == 2
