# infradossier

[![CI](https://github.com/crixuslabs/infradossier/actions/workflows/ci.yml/badge.svg)](https://github.com/crixuslabs/infradossier/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/crixuslabs/infradossier/badge)](https://scorecard.dev/viewer/?uri=github.com/crixuslabs/infradossier)

infradossier turns Terraform files, Terraform plan JSON and Kubernetes manifests into a system documentation draft, in English or Hungarian.

Auditors ask for the same things every time:

- an inventory of the system's components;
- what is reachable from the internet;
- how the data stores are encrypted and backed up;
- who can access what.

Most of that already lives in infrastructure code. infradossier writes it into a Markdown document you can review, complete and hand over, and regenerate after every change. It also lists the settings worth a second look, such as a database open to the internet or a bucket without a public access block.

It was built with Hungarian NIS2 audits in mind. In the first audit round, the supervisory authority SZTFH reported that system documentation was often incomplete. The output is generic, though, and works just as well for ISO 27001, SOC 2 or an internal review.

## Install

```sh
pipx install infradossier
```

Or from a clone: `pip install .`. It needs Python 3.11 or newer.

## Use

```sh
# Terraform and Kubernetes files in one document
infradossier infra/ k8s/ --title "Webshop" --output dossier.md

# The same in Hungarian
infradossier infra/ k8s/ --title "Webshop" --language hu --output rendszerdokumentacio.md

# Resolved values and resources inside modules, from a plan
terraform plan -out plan.out
terraform show -json plan.out > plan.json
infradossier plan.json --output dossier.md

# Machine-readable output, and a failing exit code for CI
infradossier infra/ --format json --output dossier.json
infradossier infra/ --fail-on high
```

Exit codes:

- `0`: success;
- `1`: `--fail-on` matched;
- `2`: a path does not exist.

Files that cannot be parsed are listed in the document instead of stopping the run.

## What the document contains

1. **Scope and sources:** every file read, and how many components it defined.
2. **Component inventory:** grouped into compute, containers, databases, storage, network, edge, identity, keys, secrets, logging, backup and DNS.
3. **Internet exposure:** firewall rules open to `0.0.0.0/0`, public load balancers and IP addresses, public databases, CDNs, API gateways, Kubernetes LoadBalancer and NodePort services, and ingresses.
4. **Data stores:** encryption at rest and in transit, public access and backups, as far as the code shows them.
5. **Identity and access.**
6. **Logging and monitoring.**
7. **Kubernetes workloads:** images, replicas, non-root, privileged mode and resource limits.
8. **Items to review:** with severity.
9. **To complete by hand:** the things infrastructure code cannot tell you, such as owners, data classification, RTO and RPO, suppliers, and when restores were last tested.

## What it checks

| Area | Examples |
| --- | --- |
| Exposure | Administrative and database ports open to the internet, all ports open, public database endpoints, Kubernetes API servers without IP restrictions |
| Encryption | Storage not encrypted at rest, unencrypted HTTP listeners, TLS 1.0 or 1.1 allowed, key rotation off |
| Backups | Backups disabled, retention under 7 days, no point-in-time recovery, deletion protection off |
| Identity | `Action: *` on `Resource: *` policies, AdministratorAccess attachments, long-lived access keys, RBAC disabled |
| Secrets | Passwords and tokens written into the code, Kubernetes Secrets in manifests, secret-looking environment variables, private keys created by Terraform |
| Logging | No CloudTrail, VPC flow logs, Azure diagnostic settings or GCP data access audit configuration in the files |
| Workloads | Privileged containers, host namespaces and paths, images without a fixed version, missing resource limits, namespaces without a NetworkPolicy |

AWS, Azure and Google Cloud resources are covered, along with Kubernetes manifests. Unknown resource types still appear in the inventory under "Other".

## Limitations

- **It reads files and never calls your cloud account.** Account-level defaults that live outside the code are invisible to it. Examples are an S3 account-wide public access block or EBS encryption by default. The findings affected say so.
- **Values from variables show as "set by an expression".** Run it on plan JSON to see resolved values.
- **Resources inside modules appear only with plan JSON.** Plain `.tf` files show the module call and a note.
- **It is a draft, not a compliance verdict.** Someone who knows the system has to read it.

## Magyarul

Az infradossier Terraform-fájlokból, Terraform-tervekből (JSON) és Kubernetes-manifestekből rendszerdokumentáció-vázlatot készít, magyarul is (`--language hu`). A vázlat kiindulópont a 7/2024. (VI. 24.) MK rendelet több dokumentációs intézkedéséhez, például:

- 1.5. Az EIR-ek nyilvántartása;
- 6.36. Rendszerelem-leltár;
- 13.2. Rendszerbiztonsági terv;
- 16.15. Az EIR-re vonatkozó dokumentáció;
- 2.100. Távoli hozzáférés.

Ezeket nem helyettesíti. A „Kézzel kiegészítendő” fejezet felsorolja, mit kell még hozzáírni: a felelőst, a biztonsági osztályba sorolást, a kezelt adatokat, a rendelkezésre állási célokat, a beszállítókat és a visszaállítási teszteket.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
