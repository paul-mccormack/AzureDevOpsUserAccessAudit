## What this script does

This script can be run to audit a users access to an Azure DevOps Organisation and the projects contained within the organisation.  The user who is running the project needs to be a member of `Project Collection Administrators` group in the target organisation.

#### Running the script

to run the script you have two options to authenticate into Azure DevOps.

#### Option 1. Az CLI

Log into Azure CLI for the tenant the ADO Org is attached too. The script will use the access token Az CLI gives you.

Login to AZ
```bash
az login
```

#### Option 2. Personal Access Token

This option requires you to pass a `Personal Access Token` using the `-Pat` parameter.  The token requires the following permissions in the ADO org.

* Graph
* Member Entitlement Management
* Project and Team

Using a correctly scoped PAT will allow a person who is not a member of `Project Collection Administrators` to successfully run the script and audit the users access to the org.

#### What it reports

- **Summary:** the user's name, licence, who assigned the licence, last-accessed date, and whether they are a Project Collection Administrator.
- **Findings:** colour-coded warnings. These flag:
    - Project Collection Administrator membership or other privileged organisation groups.
    - Project Administrator rights.
    - A disabled licence.
    - A user who has never accessed the organisation, or who has had no activity for 90 days (change with `-StaleDays`).
    - Access that comes only through group or Entra group membership.
- **Organisation groups:** each group, marked direct or inherited, with privileged groups in red.
- **Project access:** every project with Access, Level (Administrator, Contributor, Reader or Member), the groups that grant it, and the user's teams.
- **Membership paths:** for each project, which groups give access and how they were inherited, for example `Team X -> Contributors`.

#### Limits

- It checks group memberships and licence only. It does not check permissions on individual repos, pipelines or area paths.
- If the user is a Project Collection Administrator, every project shows as Administrator.
- If the email isn't found, the script says so and stops.

#### The Script

To run the script with output only going to the terminal use:

```PowerShell
.\Get-AdoUserAccessAudit.ps1 -Organization myorg -UserEmail user@mydomain.com
```

To run and save a shareable html and csv report use:

```PowerShell
.\Get-AdoUserAccessAudit.ps1 -Organization myorg -UserEmail user@mydomain.com -HtmlReport .\user.html -CsvPath .\user.csv
```

The script is available [here](Get-AdoUserAccessAudit.ps1)