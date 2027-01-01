# Privateer Plugin for Azure Blob Storage

A [Privateer](https://github.com/privateerproj/privateer-sdk) plugin that evaluates Azure Blob Storage accounts against the [CCC Object Storage](https://commoncloudcontrols.com/catalogs/storage/object/controls) catalog controls.

## Overview

This plugin reads the configuration of an Azure Storage Account and evaluates it against the Common Cloud Controls (CCC) Object Storage catalog. It checks encryption, access control, versioning, immutability, logging, network restrictions, and policy compliance — producing a structured report of passed, failed, and review-needed controls.

It also connects to the account's blob endpoint to test which protocols it accepts. See [Live connection checks](#live-connection-checks).

## Prerequisites

- Go 1.27.5 or later, to build from source
- An Azure subscription with a Storage Account to evaluate
- Azure credentials (one of the following):
  - An active `az login` session
  - A service principal with Reader + Security Reader roles
  - A bearer token from `az account get-access-token`

### Required Azure Permissions

The plugin performs read-only operations. Minimum required roles:

| Role | Scope | Covers |
|------|-------|--------|
| Reader | Resource group or storage account | Storage properties, blob service, diagnostics, policy assignments |
| Security Reader | Subscription | Microsoft Defender for Storage settings |

## Installation

### From source

```bash
git clone https://github.com/revanite-io/pvtr-azure-blob-storage.git
cd pvtr-azure-blob-storage
make build
```

### From releases

Download the latest binary from the [releases page](https://github.com/revanite-io/pvtr-azure-blob-storage/releases).

## Configuration

Copy `example-config.yml` and customize it:

```bash
cp example-config.yml config.yml
```

At minimum, set the `storageaccountresourceid` to your target storage account:

```yaml
services:
  myService1:
    plugin: privateer/pvtr-azure-blob-storage
    policy:
      catalogs: ["CCC.ObjStor.Controls"]
    vars:
      storageaccountresourceid: /subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.Storage/storageAccounts/<account-name>
```

### Authentication

The plugin tries authentication methods in this order:

1. **Bearer token** (short-lived, for one-off runs):
   ```yaml
   vars:
     token: <bearer-token>
   ```
   Generate via: `az account get-access-token --resource https://management.azure.com --query accessToken -o tsv`

2. **Service principal** (long-lived, for CI/automation):
   ```yaml
   vars:
     clientid: <application-client-id>
     clientsecret: <client-secret-value>
     tenantid: <azure-ad-tenant-id>
   ```

3. **DefaultAzureCredential** (no config needed) — uses `az login`, managed identity, or `AZURE_*` environment variables automatically.

## Usage

Run the plugin through [pvtr](https://github.com/privateerproj/pvtr):

```bash
pvtr install privateer/pvtr-azure-blob-storage
pvtr run --config config.yml
```

To run a binary you built yourself without `pvtr`, use its `debug` command:

```bash
make build
./pvtr-azure-blob-storage debug --service myService1 --config config.yml
```

See [Running Evaluations](docs/running-evaluations.md) for a full walkthrough, what the results mean, and the requirements you have to check by hand.

> [!NOTE]
> Releases up to v0.6.0 name the catalog `CCC.ObjStor`. Later versions name it `CCC.ObjStor.Controls`, as in the examples here. To run v0.6.0 or older, set `catalogs: ["CCC.ObjStor"]`. If a run stops with `no requested catalogs matched available suites`, see [Troubleshooting](docs/running-evaluations.md#no-requested-catalogs-matched).

### Live connection checks

For Core CN01.AR01, the plugin sends requests from the machine it runs on to the account's blob endpoint. The requirement passes only if the endpoint:

- does not answer unencrypted HTTP requests,
- uses TLS 1.3, and
- refuses TLS 1.0, 1.1 and 1.2.

An endpoint that still accepts TLS 1.2 fails. The machine needs network access to the endpoint; without it, the requirement reports `Unknown`.

## Controls Evaluated

The plugin evaluates the CCC Object Storage catalog, v2026.11, and the CCC Core controls it imports. Both catalogs are embedded in the plugin. Requirements the collected data does not show report Needs Review, with what to confirm.

The Checks column shows how much of a control the plugin can decide:

- **Automated**: the plugin decides every requirement of the control. Some can still report Needs Review, for example when policy data cannot be read.
- **Partly**: the plugin decides the requirements named in the table. The others need a manual check.
- **Manual**: no requirement of the control can pass on its own. You have to check them by hand.

[Requirements to check by hand](docs/running-evaluations.md#requirements-to-check-by-hand) lists what to confirm for each one.

### CCC.ObjStor.Controls (Object Storage)

| Control | Description | Checks |
|---------|-------------|--------|
| CN01 | Prevent requests with untrusted KMS keys | Automated |
| CN02 | Uniform bucket-level access enforcement | Automated |
| CN03 | Bucket deletion recovery and immutability | Automated |
| CN04 | Default retention policies | Automated |
| CN05 | Object versioning | Automated |
| CN07 | MFA deletion protection | Manual; AR03 fails if blob logs are off |
| CN08 | Constraints on SAS generation | Manual; AR03 and AR04 fail if shared key access is on |
| CN09 | Public access blocked | Partly: AR01, AR02 |
| CN10 | Access tier transitions | Manual |
| CN11 | Noncurrent version expiry | Manual; not applicable if versioning is off |
| CN12 | CORS origins | Manual |
| CN13 | Retention lock period | Manual |
| CN14 | Access to organization-owned accounts only | Manual |
| CN15 | Listing needs authorization | Automated |

### CCC.Core.Controls (imported)

| Control | Description | Checks |
|---------|-------------|--------|
| CN01 | Encryption in transit (TLS) | Partly: AR01, AR03; AR02 is not applicable if SFTP is off |
| CN02 | Encryption at rest | Automated |
| CN03 | Authentication required | Partly: AR04 |
| CN04 | Access attempts logged | Partly: AR02, AR03 |
| CN05 | Network access restricted | Partly: AR01, AR02, AR04, AR06, AR08 |
| CN06 | Deployment restricted to regions | Automated |
| CN07 | Defender alerts enabled | Automated |
| CN08 | Data replicated | Automated |
| CN09 | Log access controlled | Partly: AR01 |
| CN10 | Replication to untrusted prevented | Manual |
| CN11 | Encryption key protection | Partly: AR03 |
| CN14 | Recent backups | Manual |
| CN16 | Alerts on protective configuration changes | Manual |

## Development

```bash
# Run tests
make test

# Run tests with coverage
make test-cov

# Build
make build

# Tidy dependencies
make tidy
```

## Contributing

We welcome contributions. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to get started.

Looking for something to work on? Check the [contribute page](https://github.com/revanite-io/pvtr-azure-blob-storage/contribute) for good first issues.

## Related Projects

- [privateer-sdk](https://github.com/privateerproj/privateer-sdk) - The SDK this plugin is built on
- [go-gemara](https://github.com/gemaraproj/go-gemara) - Assessment framework types
- [Common Cloud Controls](https://commoncloudcontrols.com) - The control catalogs evaluated by this plugin
