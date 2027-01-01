# Running Evaluations Against Azure Infrastructure

This guide covers provisioning Azure infrastructure with Terraform and running the plugin against it.

## Prerequisites

- [Terraform](https://developer.hashicorp.com/terraform/install) >= 1.5
- [Go](https://go.dev/dl/) >= 1.27.5
- [pvtr](https://github.com/privateerproj/pvtr), if you want to run the plugin the way a CI job would
- [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) (`az`)
- An Azure subscription with Owner or Contributor + User Access Administrator role
- The following Azure resource providers registered on your subscription:
  - `Microsoft.Storage`
  - `Microsoft.KeyVault`
  - `Microsoft.OperationalInsights`
  - `Microsoft.Security`
  - `Microsoft.Authorization`

To check and register providers:

```bash
az provider show -n Microsoft.Storage --query "registrationState"
az provider register -n Microsoft.Storage
```

## 1. Authenticate to Azure

```bash
az login
az account set --subscription <your-subscription-id>
```

## 2. Provision Infrastructure

### Configure variables

```bash
cd iac/env/test
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars` with your values:

```hcl
subscription_id = "<your-subscription-id>"
allowed_ips     = ["<your-public-ip>"]
```

To find your public IP:

```bash
curl -s https://ifconfig.me
```

Optional overrides (defaults shown):

| Variable | Default | Description |
|---|---|---|
| `location` | `centralus` | Azure region |
| `resource_group_name` | `rg-pvtr-abs-test` | Resource group name |
| `storage_account_name` | (auto-generated) | Storage account name |
| `immutability_state` | `Unlocked` | `Disabled`, `Unlocked`, or `Locked` |
| `allowed_locations` | `[location]` | Regions allowed by Azure Policy |

> **Warning**: Setting `immutability_state = "Locked"` is irreversible and prevents resource deletion. Use `Unlocked` for testing.

### Apply

```bash
terraform init
terraform plan
terraform apply
```

Note the outputs — you'll need `storage_account_resource_id` for the plugin config.

```bash
terraform output storage_account_resource_id
```

## 3. Build the Plugin

From the repository root:

```bash
make build
```

This produces the `pvtr-azure-blob-storage` binary in the project root.

## 4. Configure the Plugin

Create or update `config.yml` in the repository root:

```yaml
loglevel: debug
write-directory: evaluation_results
services:
  myService1:
    plugin: local/pvtr-azure-blob-storage # the binary you built; use privateer/pvtr-azure-blob-storage for a release
    policy:
      catalogs: ["CCC.ObjStor.Controls"]
      applicability:
        - tlp-amber
        - tlp-red
        - tlp-clear
        - tlp-green
    vars:
      storageaccountresourceid: <storage_account_resource_id from terraform output>
```

Replace the `storageaccountresourceid` value with the full resource ID from Terraform output, e.g.:

```
/subscriptions/328eb894-.../resourceGroups/rg-pvtr-abs-test/providers/Microsoft.Storage/storageAccounts/pvtrabstest
```

## 5. Run the Plugin

### With pvtr

Install the binary you built as a local plugin, then run it:

```bash
pvtr install --local ./pvtr-azure-blob-storage
pvtr run --config config.yml
```

To use a published release instead, run `pvtr install privateer/pvtr-azure-blob-storage` and set `plugin: privateer/pvtr-azure-blob-storage` in the config.

### Without pvtr

The binary is a plugin, so running it on its own evaluates nothing. Use its `debug` command, which runs one service:

```bash
./pvtr-azure-blob-storage debug --service myService1 --config config.yml
```

Results are written to the `evaluation_results/` directory in YAML format.

### Understanding Results

Each assessment step produces one of these results:

| Result | Meaning |
|---|---|
| `Passed` | The control requirement is satisfied |
| `Failed` | The control requirement is not met |
| `NeedsReview` | The plugin does not collect the data that would decide this; the message says what to confirm |
| `NotApplicable` | The requirement does not apply, for example an SSH requirement when SFTP is off |
| `Unknown` | Data the check needs is missing, or the check could not be completed |
| `NotRun` | The check did not run, for example because the run was interrupted |

### Needs Review and exit codes

A well-configured account still ends as Needs Review. 36 of the 77 requirements can only report `NeedsReview`, because the plugin does not collect the data that would decide them.

`pvtr run` exits with status 1 when any requirement is `Failed`, `NeedsReview` or `Unknown`. A CI job that runs the full catalog therefore does not exit 0, even when nothing failed. To tell the cases apart, read the results file instead of relying on the exit code.

### Requirements to check by hand

These 36 requirements always need a manual check. The applicability levels in your config decide which of them are evaluated.

**CCC.ObjStor.Controls**

| Requirement | Confirm that |
|---|---|
| CN07.AR01, AR02 | Deleting blobs needs MFA, for example through Conditional Access. Azure Storage has no MFA delete of its own |
| CN08.AR01, AR02, AR05 | Each SAS has a bounded expiry, covers one blob and grants one operation |
| CN09.AR03, AR04 | Only privileged identities can allow public blob access again, and an Azure Policy denies it for accounts with TLP amber or red data |
| CN10.AR01, AR02, AR03 | Access tier changes go only to approved tiers, need approval when they lower durability, and are logged |
| CN12.AR01, AR02 | No CORS rule allows the wildcard origin, and every allowed origin is on your allowlist |
| CN13.AR01 | No locked immutability policy exceeds your maximum retention period, including policies on containers and blobs |
| CN14.AR01 | Requests from inside the trust perimeter reach only storage accounts your organization owns |

**CCC.Core.Controls**

| Requirement | Confirm that |
|---|---|
| CN01.AR07 | Each open port runs only the protocol IANA assigns to it |
| CN01.AR08 | Connections to the account use mutual TLS |
| CN03.AR01, AR03 | A Conditional Access policy requires MFA for everyone who can view or manage the account in the portal |
| CN03.AR02 | Every request to change the account or its data needs a credential |
| CN04.AR01 | The Activity Log for the account is kept or exported for as long as you need it |
| CN05.AR03 | No identity from another tenant can manage the account unless it is approved |
| CN05.AR05 | Callers outside the trust perimeter get no response that shows the account exists |
| CN05.AR07 | Management requests can come only from inside the trust perimeter |
| CN09.AR02, AR03 | An Azure Policy or similar control keeps the account's logs from being turned off or redirected |
| CN09.AR04, CN16.AR01 | An alert notifies a monitored channel when logs are redirected or a protective setting is weakened |
| CN10.AR01 | Object replication copies data only to approved accounts |
| CN11.AR01 | The encryption keys use current algorithms |
| CN11.AR02, AR05, AR06 | The encryption keys rotate within the required period: 365 days for TLP clear and green, 180 for amber, 90 for red |
| CN11.AR04 | Only approved people and services can use the encryption keys |
| CN14.AR01 | Backups cannot be changed or deleted for 30 days |
| CN14.AR02, AR03 | The latest backup is at most 30 days old, or 14 days for TLP red |

A few other requirements can fail or need review, but never pass on their own:

- ObjStor CN07.AR03 needs review once blob logs are on.
- ObjStor CN08.AR03 and AR04 need review once shared key access is off.
- ObjStor CN11.AR01 needs review once versioning is on.
- Core CN01.AR02 needs review when SFTP is on.

## 6. Tear Down Infrastructure

When finished, destroy the resources to avoid ongoing costs:

```bash
cd iac/env/test
terraform destroy
```

> **Note**: If `immutability_state` was set to `Locked`, the storage account cannot be deleted by Terraform. You will need to wait for the immutability period to expire or manually remove it through Azure support.

## Troubleshooting

### No requested catalogs matched

```
no requested catalogs matched available suites. requested=[CCC.ObjStor] available=[CCC.ObjStor.Controls]
```

The catalog was renamed after v0.6.0. Change `catalogs: ["CCC.ObjStor"]` to `catalogs: ["CCC.ObjStor.Controls"]` in your config.

The new catalog also has more requirements: 35 for object storage instead of 17, and 42 Core requirements that were not evaluated before. Expect results you have not seen in earlier runs.

If the message shows the two names the other way round, the plugin you installed is v0.6.0 or older. Do one of these:

- Set `catalogs: ["CCC.ObjStor"]` to run the version you have.
- Build the plugin from `main`, install it with `pvtr install --local ./pvtr-azure-blob-storage`, and set `plugin: local/pvtr-azure-blob-storage`.

### Requested plugin that is not installed

```
requested plugin that is not installed: pvtr-azure-blob-storage
```

`pvtr` needs the full plugin name in the config: `privateer/pvtr-azure-blob-storage` for a release, or `local/pvtr-azure-blob-storage` for a binary installed with `--local`. `pvtr list` shows what is installed.

### "This binary is a plugin"

The binary was started without a command. Add `debug` after its name, or run it through `pvtr`. See [Run the Plugin](#5-run-the-plugin).

### Provider registration errors

If you see `AuthorizationFailed` errors about resource provider registration, ensure the required providers are registered:

```bash
az provider register -n Microsoft.Storage
az provider register -n Microsoft.KeyVault
az provider register -n Microsoft.OperationalInsights
az provider register -n Microsoft.Security
```

The Terraform configuration uses `resource_provider_registrations = "none"` to avoid automatic registration, which requires elevated permissions.

### Storage account access denied

The Terraform provider uses Azure AD authentication for storage data plane operations (`storage_use_azuread = true`). Ensure your authenticated identity has the `Storage Blob Data Owner` role on the subscription or storage account.

### Plugin can't reach storage account

The TLS checks connect to the blob endpoint from the machine that runs the plugin, and report `Unknown` if it cannot be reached.

The storage account restricts network access to IPs listed in `allowed_ips`. Ensure your current public IP is included in `terraform.tfvars`.
