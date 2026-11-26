<#
.SYNOPSIS
    Audits one user's access to an Azure DevOps organisation and every project in it. READ-ONLY.

.DESCRIPTION
    For the supplied user it reports:
      * Licence / access level, status and last-accessed date
      * Organisation-level group memberships (flagging privileged groups)
      * For every project: whether the user has access, their effective role level,
        the groups that grant it (direct or inherited, incl. Entra ID groups) and teams
      * Findings (privileged access, stale account, disabled licence, etc.)

    Run as a member of Project Collection Administrators.
    Authentication: an existing 'az login' session (default) or a PAT (-Pat).
    A PAT needs scopes: Graph (Read), Member Entitlement Management (Read), Project and Team (Read).

.PARAMETER Organization
    Azure DevOps organisation name (the 'contoso' in dev.azure.com/contoso).

.PARAMETER UserEmail
    Email address / UPN of the user to audit.

.PARAMETER Pat
    Optional Personal Access Token. If omitted, a token is obtained from Azure CLI.

.PARAMETER HtmlReport
    Optional path for a self-contained HTML report.

.PARAMETER CsvPath
    Optional path for a flat CSV export (one row per group membership).

.PARAMETER StaleDays
    Days without activity after which the account is flagged as stale. Default 90.

.EXAMPLE
    .\Get-AdoUserAccessAudit.ps1 -Organization contoso -UserEmail jane.doe@contoso.com

.EXAMPLE
    .\Get-AdoUserAccessAudit.ps1 -Organization contoso -UserEmail jane.doe@contoso.com -HtmlReport .\jane.html -CsvPath .\jane.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Organization,
    [Parameter(Mandatory)][string]$UserEmail,
    [string]$Pat,
    [string]$HtmlReport,
    [string]$CsvPath,
    [int]$StaleDays = 90
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$Org        = [uri]::EscapeDataString($Organization)
$DevUrl     = "https://dev.azure.com/$Org"
$VsspsUrl   = "https://vssps.dev.azure.com/$Org"
$VsaexUrl   = "https://vsaex.dev.azure.com/$Org"
$AdoResourceId = '499b84ac-1321-427f-aa17-267ca6975798'

# ----------------------------------------------------------------------------------------------
# Auth + REST helper
# ----------------------------------------------------------------------------------------------
function Get-AuthHeader {
    if ($Pat) {
        $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(":$Pat"))
        return @{ Authorization = "Basic $b64" }
    }
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw "No -Pat supplied and Azure CLI ('az') was not found. Install Azure CLI and run 'az login', or pass -Pat."
    }
    $token = (& az account get-access-token --resource $AdoResourceId --query accessToken -o tsv 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $token) {
        throw "Could not get a token from Azure CLI. Run 'az login' (with the account that is a Project Collection Administrator) and retry, or pass -Pat."
    }
    return @{ Authorization = "Bearer $($token.Trim())" }
}
$script:Headers = Get-AuthHeader

function Invoke-AdoApi {
    param([string]$Uri, [switch]$Paged, [switch]$AllowNotFound)
    $results = New-Object System.Collections.ArrayList
    $token = $null
    do {
        $u = $Uri
        if ($token) {
            $sep = if ($u.Contains('?')) { '&' } else { '?' }
            $u = "$u${sep}continuationToken=$([uri]::EscapeDataString($token))"
        }
        try {
            $resp = Invoke-WebRequest -Uri $u -Headers $script:Headers -Method Get -UseBasicParsing
        } catch {
            $code = $null
            if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($code -eq 404 -and $AllowNotFound) { return $null }
            switch ($code) {
                401 { throw "401 Unauthorised calling $Uri - token/PAT invalid, expired, or from the wrong tenant." }
                403 { throw "403 Forbidden calling $Uri - the account needs Project Collection Administrator rights (or PAT scopes are missing)." }
                default { throw "Request failed ($code) for $Uri : $($_.Exception.Message)" }
            }
        }
        if ($resp.Content -match '^\s*<') {
            throw "Received an HTML sign-in page from $Uri - authentication failed (check PAT / az login / organisation name)."
        }
        $body = $resp.Content | ConvertFrom-Json
        if (-not $Paged) { return $body }
        if ($null -ne $body.value) { foreach ($v in $body.value) { [void]$results.Add($v) } }
        $token = $resp.Headers['x-ms-continuationtoken']
        if ($token -is [array]) { $token = $token[0] }
        if (-not $token -and $body.PSObject.Properties['continuationToken'] -and $body.continuationToken) {
            $token = @($body.continuationToken)[0]
        }
    } while ($token)
    return ,$results.ToArray()
}

# ----------------------------------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------------------------------
function Write-Banner([string]$Text) {
    $line = '=' * 100
    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host " $Text" -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
}
function Write-Section([string]$Text) {
    Write-Host ''
    Write-Host "--- $Text " -ForegroundColor Cyan -NoNewline
    Write-Host ('-' * [Math]::Max(3, 95 - $Text.Length)) -ForegroundColor DarkCyan
}
function Limit([string]$s, [int]$n) { if ($s.Length -gt $n) { $s.Substring(0, $n - 3) + '...' } else { $s } }

# Prints an aligned, colour-coded table. $Color is a scriptblock receiving the row and returning a colour name.
function Write-Table {
    param($Rows, [string[]]$Columns, [scriptblock]$Color, [int]$MaxWidth = 60)
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { Write-Host '  (none)' -ForegroundColor DarkGray; return }
    $w = @{}
    foreach ($c in $Columns) {
        $max = $c.Length
        foreach ($r in $Rows) { $len = (Limit ([string]$r.$c) $MaxWidth).Length; if ($len -gt $max) { $max = $len } }
        $w[$c] = $max
    }
    $hdr = '  ' + (($Columns | ForEach-Object { $_.PadRight($w[$_]) }) -join '  ')
    Write-Host $hdr -ForegroundColor White
    Write-Host ('  ' + (($Columns | ForEach-Object { ('-' * $w[$_]) }) -join '  ')) -ForegroundColor DarkGray
    foreach ($r in $Rows) {
        $colour = 'Gray'
        if ($Color) { $colour = & $Color $r }
        Write-Host ('  ' + (($Columns | ForEach-Object { (Limit ([string]$r.$_) $MaxWidth).PadRight($w[$_]) }) -join '  ')) -ForegroundColor $colour
    }
}
function Enc([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) }

# ----------------------------------------------------------------------------------------------
# 1. Resolve the user
# ----------------------------------------------------------------------------------------------
Write-Banner "Azure DevOps access audit: $Organization"
Write-Host " Looking up $UserEmail ..." -ForegroundColor Gray

$allUsers = Invoke-AdoApi -Uri "$VsspsUrl/_apis/graph/users?api-version=7.1-preview.1" -Paged
$user = $allUsers | Where-Object {
    ($_.mailAddress -and $_.mailAddress -ieq $UserEmail) -or ($_.principalName -and $_.principalName -ieq $UserEmail)
} | Select-Object -First 1

if (-not $user) {
    Write-Host ''
    Write-Host " User '$UserEmail' was not found in organisation '$Organization'." -ForegroundColor Red
    Write-Host " Possible reasons: wrong email/UPN, the user has never been added to the organisation," -ForegroundColor Yellow
    Write-Host " or the user was removed. (Users who have never signed in and have no group-based licence are not materialised.)" -ForegroundColor Yellow
    return
}

# ----------------------------------------------------------------------------------------------
# 2. Licence / entitlement
# ----------------------------------------------------------------------------------------------
$entitlement = $null
try {
    $sk = Invoke-AdoApi -Uri "$VsspsUrl/_apis/graph/storagekeys/$($user.descriptor)?api-version=7.1-preview.1" -AllowNotFound
    if ($sk -and $sk.value) {
        $entitlement = Invoke-AdoApi -Uri "$VsaexUrl/_apis/userentitlements/$($sk.value)?api-version=7.1-preview.3" -AllowNotFound
    }
} catch { Write-Host " (Could not read licence information: $($_.Exception.Message))" -ForegroundColor DarkYellow }

# ----------------------------------------------------------------------------------------------
# 3. Projects + teams
# ----------------------------------------------------------------------------------------------
$projects = Invoke-AdoApi -Uri "$DevUrl/_apis/projects?`$top=500&api-version=7.1" -Paged
$projectById = @{}
foreach ($p in $projects) { $projectById[$p.id.ToLower()] = $p }

$teamIds = @{}
try {
    $skip = 0
    do {
        $tp = Invoke-AdoApi -Uri "$DevUrl/_apis/teams?`$top=500&`$skip=$skip&api-version=7.1-preview.3" -Paged
        foreach ($t in $tp) { $teamIds[$t.id.ToLower()] = $t }
        $skip += 500
    } while ($tp.Count -ge 500)
} catch { Write-Host " (Could not list teams: $($_.Exception.Message))" -ForegroundColor DarkYellow }

# ----------------------------------------------------------------------------------------------
# 4. Transitive group memberships (walk upwards, tracking the path)
# ----------------------------------------------------------------------------------------------
$groupCache = @{}
function Get-Group([string]$Descriptor) {
    if (-not $groupCache.ContainsKey($Descriptor)) {
        $groupCache[$Descriptor] = Invoke-AdoApi -Uri "$VsspsUrl/_apis/graph/groups/$Descriptor`?api-version=7.1-preview.1" -AllowNotFound
    }
    $groupCache[$Descriptor]
}

$memberships = New-Object System.Collections.ArrayList
$visited = @{}
$queue = New-Object System.Collections.Queue
$queue.Enqueue(@{ Descriptor = $user.descriptor; Path = @(); Depth = 0 })
$n = 0
while ($queue.Count -gt 0) {
    $item = $queue.Dequeue()
    $n++
    Write-Progress -Activity 'Resolving group memberships' -Status "Groups found: $($memberships.Count)" -PercentComplete ([Math]::Min(99, $n))
    $ups = Invoke-AdoApi -Uri "$VsspsUrl/_apis/graph/Memberships/$($item.Descriptor)?direction=up&api-version=7.1-preview.1" -Paged
    foreach ($m in $ups) {
        $cd = $m.containerDescriptor
        if ($visited.ContainsKey($cd)) { continue }
        $visited[$cd] = $true
        $g = Get-Group $cd
        if (-not $g) { continue }
        $path = @($item.Path) + @($g.displayName)
        $projId = $null
        if ($g.domain -match 'TeamProject/([0-9a-fA-F-]{36})') { $projId = $Matches[1].ToLower() }
        $isTeam = $false
        if ($g.originId -and $teamIds.ContainsKey(([string]$g.originId).ToLower())) { $isTeam = $true }
        [void]$memberships.Add([pscustomobject]@{
            Group       = $g.displayName
            Principal   = $g.principalName
            Origin      = $g.origin
            Scope       = if ($projId) { 'Project' } else { 'Organisation' }
            ProjectId   = $projId
            ProjectName = if ($projId -and $projectById.ContainsKey($projId)) { $projectById[$projId].name } else { $null }
            IsTeam      = $isTeam
            Direct      = ($item.Depth -eq 0)
            Via         = (@($item.Path) -join ' -> ')
            Path        = ($path -join ' -> ')
        })
        $queue.Enqueue(@{ Descriptor = $cd; Path = $path; Depth = $item.Depth + 1 })
    }
}
Write-Progress -Activity 'Resolving group memberships' -Completed

# ----------------------------------------------------------------------------------------------
# 5. Analyse
# ----------------------------------------------------------------------------------------------
$orgGroups = @($memberships | Where-Object { $_.Scope -eq 'Organisation' } | Sort-Object { -[int]$_.Direct }, Group)
$isPCA = [bool]($orgGroups | Where-Object { $_.Group -eq 'Project Collection Administrators' })
$privilegedOrg = 'Project Collection Administrators|Project Collection Service Accounts|Project Collection Build Administrators|Project Collection Build Service Accounts|Project Collection Proxy Service Accounts|Project Collection Test Service Accounts'

$roleRank = @{ 'Administrator' = 4; 'Contributor' = 3; 'Reader' = 2; 'Member' = 1; 'None' = 0 }
function Get-ProjectLevel($groups, [bool]$pca) {
    if ($pca) { return 'Administrator' }
    $names = @($groups | ForEach-Object { $_.Group })
    if ($names -contains 'Project Administrators') { return 'Administrator' }
    if ($names -contains 'Contributors')           { return 'Contributor' }
    if ($names -contains 'Readers')                { return 'Reader' }
    if ($groups.Count -gt 0)                       { return 'Member' }
    return 'None'
}

$projectRows = foreach ($p in ($projects | Sort-Object name)) {
    $pid2 = $p.id.ToLower()
    $gs = @($memberships | Where-Object { $_.ProjectId -eq $pid2 })
    $level = Get-ProjectLevel $gs $isPCA
    $access = if ($level -ne 'None') { 'Yes' } else { 'No' }
    $roleGroups = @($gs | Where-Object { -not $_.IsTeam -and $_.Group -ne 'Project Valid Users' } | ForEach-Object { $_.Group })
    $teams = @($gs | Where-Object { $_.IsTeam } | ForEach-Object { $_.Group })
    $viaNote = ''
    if ($isPCA) { $viaNote = 'Project Collection Administrators (full control)' }
    [pscustomobject]@{
        Project    = $p.name
        Visibility = $p.visibility
        Access     = $access
        Level      = $level
        Groups     = ($roleGroups -join ', ')
        Teams      = ($teams -join ', ')
        Note       = $viaNote
        Detail     = $gs
    }
}
$accessible = @($projectRows | Where-Object { $_.Access -eq 'Yes' })

# Findings
$findings = New-Object System.Collections.ArrayList
function Add-Finding($sev, $text) { [void]$findings.Add([pscustomobject]@{ Severity = $sev; Text = $text }) }

if ($isPCA) { Add-Finding 'HIGH' 'Member of Project Collection Administrators - full control of the organisation and all projects.' }
foreach ($g in ($orgGroups | Where-Object { $_.Group -match $privilegedOrg -and $_.Group -ne 'Project Collection Administrators' })) {
    Add-Finding 'HIGH' "Member of privileged organisation group '$($g.Group)' ($(if ($g.Direct) {'direct'} else {'via ' + $g.Via}))."
}
$adminProjects = @($projectRows | Where-Object { $_.Level -eq 'Administrator' -and -not $isPCA })
if ($adminProjects.Count -gt 0) { Add-Finding 'HIGH' "Project Administrator in $($adminProjects.Count) project(s): $(($adminProjects | ForEach-Object { $_.Project }) -join ', ')." }
if ($entitlement) {
    $st = $entitlement.accessLevel.status
    if ($st -and $st -ne 'active') { Add-Finding 'WARN' "Licence status is '$st'. $($entitlement.accessLevel.statusMessage)" }
    $la = $null
    if ($entitlement.lastAccessedDate) { $la = [datetime]$entitlement.lastAccessedDate }
    if (-not $la -or $la.Year -lt 2000) { Add-Finding 'WARN' 'User has never accessed the organisation.' }
    elseif (((Get-Date).ToUniversalTime() - $la.ToUniversalTime()).TotalDays -gt $StaleDays) {
        Add-Finding 'WARN' "No activity for more than $StaleDays days (last accessed $($la.ToString('yyyy-MM-dd')))."
    }
    if ($entitlement.accessLevel.accountLicenseType -eq 'stakeholder') { Add-Finding 'INFO' 'Licence is Stakeholder (limited features).' }
} else {
    Add-Finding 'WARN' 'No licence/entitlement record found for this user.'
}
if ($accessible.Count -eq 0) { Add-Finding 'INFO' 'User has no access to any project.' }
$projOnlyInherited = @($accessible | Where-Object { -not ($_.Detail | Where-Object { $_.Direct }) -and -not $isPCA })
if ($projOnlyInherited.Count -gt 0) { Add-Finding 'INFO' "Access to $($projOnlyInherited.Count) project(s) is only via inherited/group (e.g. Entra group) membership." }
if (-not $findings.Count) { Add-Finding 'OK' 'No notable findings.' }

# ----------------------------------------------------------------------------------------------
# 6. Console report
# ----------------------------------------------------------------------------------------------
$lastAccessed = 'n/a'
if ($entitlement -and $entitlement.lastAccessedDate) {
    $la = [datetime]$entitlement.lastAccessedDate
    $lastAccessed = if ($la.Year -lt 2000) { 'Never' } else { $la.ToString('yyyy-MM-dd HH:mm') }
}
$licence = if ($entitlement) { "$($entitlement.accessLevel.licenseDisplayName) ($($entitlement.accessLevel.status))" } else { 'unknown' }
$licSource = if ($entitlement) { $entitlement.accessLevel.assignmentSource } else { 'n/a' }

Write-Banner "USER: $($user.displayName)"
$summary = [ordered]@{
    'Email'              = $UserEmail
    'Principal name'     = $user.principalName
    'Identity origin'    = $user.origin
    'Licence'            = $licence
    'Licence assigned by'= $licSource
    'Last accessed'      = $lastAccessed
    'Org administrator'  = $(if ($isPCA) { 'YES (Project Collection Administrator)' } else { 'No' })
    'Projects in org'    = $projects.Count
    'Projects w/ access' = $accessible.Count
    'Audit run (UTC)'    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
}
foreach ($k in $summary.Keys) {
    $col = 'Gray'
    if ($k -eq 'Org administrator' -and $isPCA) { $col = 'Red' }
    Write-Host ('  {0,-20} {1}' -f $k, $summary[$k]) -ForegroundColor $col
}

Write-Section 'FINDINGS'
foreach ($f in $findings) {
    $col = switch ($f.Severity) { 'HIGH' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
    Write-Host ('  [{0,-4}] {1}' -f $f.Severity, $f.Text) -ForegroundColor $col
}

Write-Section "ORGANISATION-LEVEL GROUP MEMBERSHIPS ($($orgGroups.Count))"
$orgRows = $orgGroups | ForEach-Object {
    [pscustomobject]@{
        Group      = $_.Group
        Type       = if ($_.Origin -eq 'aad') { 'Entra group' } else { 'ADO group' }
        Membership = if ($_.Direct) { 'Direct' } else { 'Inherited' }
        Via        = if ($_.Direct) { '-' } else { $_.Via }
    }
}
Write-Table -Rows $orgRows -Columns 'Group', 'Type', 'Membership', 'Via' -Color {
    param($r) if ($r.Group -match $privilegedOrg) { 'Red' } else { 'Gray' }
}

Write-Section "PROJECT ACCESS ($($accessible.Count) of $($projects.Count) projects)"
$sorted = $projectRows | Sort-Object @{ Expression = { -$roleRank[$_.Level] } }, Project
Write-Table -Rows $sorted -Columns 'Project', 'Access', 'Level', 'Groups', 'Teams' -MaxWidth 45 -Color {
    param($r)
    switch ($r.Level) { 'Administrator' { 'Red' } 'Contributor' { 'Green' } 'Reader' { 'Cyan' } 'Member' { 'Gray' } default { 'DarkGray' } }
}
if ($isPCA) { Write-Host '  Note: Project Collection Administrators have full control of every project.' -ForegroundColor Red }

Write-Section 'MEMBERSHIP PATHS (how access is granted)'
foreach ($r in ($sorted | Where-Object { $_.Access -eq 'Yes' })) {
    Write-Host "  $($r.Project)" -ForegroundColor White
    foreach ($d in ($r.Detail | Sort-Object { -[int]$_.Direct }, Group)) {
        $tag = if ($d.Direct) { 'direct   ' } else { 'inherited' }
        Write-Host ("    [{0}] {1}{2}" -f $tag, $d.Group, $(if ($d.IsTeam) { ' (team)' } else { '' })) -ForegroundColor Gray -NoNewline
        if (-not $d.Direct) { Write-Host "   <- $($d.Via)" -ForegroundColor DarkGray } else { Write-Host '' }
    }
}
Write-Host ''
Write-Host ' Legend: Red = administrator/privileged, Green = contributor, Cyan = reader, Gray = member/other' -ForegroundColor DarkGray
Write-Host ' Scope : group memberships and licence only. Per-resource ACLs (repos, pipelines, area paths) are not evaluated.' -ForegroundColor DarkGray

# ----------------------------------------------------------------------------------------------
# 7. Exports
# ----------------------------------------------------------------------------------------------
if ($CsvPath) {
    $memberships | Select-Object @{n='User';e={$UserEmail}}, Scope, ProjectName, Group, Principal, Origin, IsTeam, Direct, Path |
        Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host " CSV written: $CsvPath" -ForegroundColor Green
}

if ($HtmlReport) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!doctype html><html><head><meta charset="utf-8"><title>ADO access audit</title><style>')
    [void]$sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;background:#fafafa}h1{margin-bottom:4px}h2{border-bottom:2px solid #0078d4;padding-bottom:4px;margin-top:32px}')
    [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;font-size:14px}th{background:#0078d4;color:#fff}')
    [void]$sb.AppendLine('.b{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}.Administrator,.HIGH{background:#c50f1f}.Contributor,.OK{background:#107c10}.Reader{background:#0078d4}.Member,.INFO{background:#767676}.None{background:#bbb}.WARN{background:#ca5010}')
    [void]$sb.AppendLine('.kv td:first-child{font-weight:600;width:200px}details{margin:4px 0}summary{cursor:pointer;font-weight:600}.mut{color:#666;font-size:13px}</style></head><body>')
    [void]$sb.AppendLine("<h1>Azure DevOps access audit</h1><div class='mut'>Organisation: $(Enc $Organization) &middot; generated $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC</div>")
    [void]$sb.AppendLine("<h2>User</h2><table class='kv'>")
    foreach ($k in $summary.Keys) { [void]$sb.AppendLine("<tr><td>$(Enc $k)</td><td>$(Enc ([string]$summary[$k]))</td></tr>") }
    [void]$sb.AppendLine('</table><h2>Findings</h2><table>')
    foreach ($f in $findings) { [void]$sb.AppendLine("<tr><td style='width:80px'><span class='b $($f.Severity)'>$($f.Severity)</span></td><td>$(Enc $f.Text)</td></tr>") }
    [void]$sb.AppendLine('</table><h2>Organisation-level groups</h2><table><tr><th>Group</th><th>Type</th><th>Membership</th><th>Via</th></tr>')
    foreach ($r in $orgRows) {
        $badge = if ($r.Group -match $privilegedOrg) { " <span class='b HIGH'>privileged</span>" } else { '' }
        [void]$sb.AppendLine("<tr><td>$(Enc $r.Group)$badge</td><td>$(Enc $r.Type)</td><td>$(Enc $r.Membership)</td><td>$(Enc $r.Via)</td></tr>")
    }
    [void]$sb.AppendLine("</table><h2>Project access ($($accessible.Count) of $($projects.Count))</h2><table><tr><th>Project</th><th>Level</th><th>Groups</th><th>Teams</th><th>Membership paths</th></tr>")
    foreach ($r in $sorted) {
        $det = ''
        if ($r.Detail.Count -gt 0) {
            $det = '<details><summary>' + $r.Detail.Count + ' membership(s)</summary><ul>'
            foreach ($d in ($r.Detail | Sort-Object { -[int]$_.Direct }, Group)) {
                $det += "<li>$(Enc $d.Group) <span class='mut'>[$(if ($d.Direct) {'direct'} else {'inherited'})]$(if (-not $d.Direct) { ' via ' + (Enc $d.Via) })</span></li>"
            }
            $det += '</ul></details>'
        } elseif ($isPCA) { $det = "<span class='mut'>Project Collection Administrator</span>" }
        [void]$sb.AppendLine("<tr><td>$(Enc $r.Project)</td><td><span class='b $($r.Level)'>$($r.Level)</span></td><td>$(Enc $r.Groups)</td><td>$(Enc $r.Teams)</td><td>$det</td></tr>")
    }
    [void]$sb.AppendLine("</table><p class='mut'>Scope: group memberships and licence only. Per-resource ACLs are not evaluated.</p></body></html>")
    [System.IO.File]::WriteAllText($HtmlReport, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host " HTML report written: $HtmlReport" -ForegroundColor Green
}
