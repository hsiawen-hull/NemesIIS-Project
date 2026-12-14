# Deploy the NemesIIS hunts to Microsoft Sentinel

**Runs in:** Microsoft Sentinel (Hunting) · **What it creates:** 17 saved hunting queries

One deployment saves the NemesIIS hunts from [`../nemesiis_hunts_sentinel.kql`](../nemesiis_hunts_sentinel.kql) as
**Hunting queries** in your Sentinel workspace, named `NemesIIS 1: ...` to `NemesIIS 17: ...`. You can then run them from
**Threat management > Hunting** instead of copying each query by hand.

**It is safe to deploy in production.** Hunting queries are read-only and only run when someone runs them. The
template creates nothing else: no analytics rules, no automation, no watchlists.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fhsiawen-hull%2FNemesIIS-Project%2Fhunts-2026-12-13%2Fmicrosoft%2Fsentinel%2Fdeploy%2Fnemesiis_hunting_queries.json)

Or with the Azure CLI:

```
az deployment group create -g <resource-group> --template-uri https://raw.githubusercontent.com/hsiawen-hull/NemesIIS-Project/hunts-2026-12-13/microsoft/sentinel/deploy/nemesiis_hunting_queries.json --parameters workspace=<workspace-name>
```

## Before you deploy

- Deploy into the **resource group that holds your Sentinel workspace**, and give the workspace name when asked.
- You need **Microsoft Sentinel Contributor** (or Log Analytics Contributor) on the workspace, plus permission to run
  deployments in that resource group.
- The button deploys the reviewed release tagged `hunts-2026-12-13`, not whatever is newest on the main branch.

## What you get

- 17 hunting queries (1, 3–17 and 4b). Hunt 2 is commented out in the source file (hunts 1 and 13 cover it better), so it is not deployed.
- **Hunt 14 needs your own values.** Its name ends "(fill in your values first)": open it and replace `<sha256-1>`,
  `<sha256-2>` and the page name with the `App_Web_*.dll` hashes and names your compile hunts found, then run it.
- Each query keeps a **fixed ID**. Deploying again updates the same 17 queries rather than adding copies, and it
  **replaces any edits you made to them in the portal** (including your hunt 14 values). Save edited copies under a
  new name if you want to keep them.
- Which data each hunt needs, and what a hit means: [`../../README.md`](../../README.md).

## Maintainers

The template is generated. After changing `nemesiis_hunts_sentinel.kql`, run `python3 gen_hunting_template.py`, commit
both files, and tag a new release; then update the tag in this README. `python3 gen_hunting_template.py --check` fails
if the template is out of date.
