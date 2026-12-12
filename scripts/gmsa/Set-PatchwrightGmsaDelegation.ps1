<#
.SYNOPSIS
    Delegates (or revokes) the minimum Active Directory rights Patchwright's
    AD integration account needs to provision gMSAs for patchwright-agent.

.DESCRIPTION
    Grants, and with -Revoke removes, exactly these access control entries:

      On -GmsaOU (this OU only):
        Create / delete child objects of class msDS-GroupManagedServiceAccount
      On gMSA objects below -GmsaOU:
        Read / write msDS-GroupMSAMembership (who may retrieve the password)
      On -GroupOU (this OU only):
        Create / delete child objects of class group
      On group objects below -GroupOU:
        Read / write member

    It grants nothing on the forest's KDS root keys: Patchwright only needs
    to see that one exists, which every domain account can. Full read of a
    root key would let the account compute every gMSA password in the forest.
    -KdsRead grants nothing; -KdsRead -Revoke removes the two entries it
    once added to the root key container (run that as an Enterprise Admin).

    Run it as a Domain Admin on a machine with the ActiveDirectory
    PowerShell module (RSAT). Supports -WhatIf.

    Verify with `dsacls <OU>` and Patchwright's POST /api/v1/gmsa/{id}/check,
    which reads allowedChildClassesEffective to prove the rights work.

.EXAMPLE
    .\Set-PatchwrightGmsaDelegation.ps1 -Account svc-patchwright-ad `
        -GmsaOU  'OU=Patchwright gMSA,OU=Service Accounts,DC=corp,DC=example,DC=com' `
        -GroupOU 'OU=Patchwright Hosts,OU=Groups,DC=corp,DC=example,DC=com' -WhatIf
#>
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)] [string] $Account,   # sAMAccountName, DOMAIN\name or DN
    [Parameter(Mandatory = $true)] [string] $GmsaOU,
    [Parameter(Mandatory = $true)] [string] $GroupOU,
    [switch] $KdsRead,
    [switch] $Revoke
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$root = Get-ADRootDSE

# ACEs name classes and attributes by their schemaIDGUID. Looking them up
# (instead of hard-coding GUIDs) keeps the script honest across forests.
function Get-SchemaGuid([string] $ldapName) {
    $o = Get-ADObject -SearchBase $root.schemaNamingContext -LDAPFilter "(lDAPDisplayName=$ldapName)" -Properties schemaIDGUID
    if (-not $o) { throw "The schema has no '$ldapName'. gMSAs need the Windows Server 2012 schema or later." }
    return [guid] $o.schemaIDGUID
}
$guid = @{
    gmsa       = Get-SchemaGuid 'msDS-GroupManagedServiceAccount'
    membership = Get-SchemaGuid 'msDS-GroupMSAMembership'
    group      = Get-SchemaGuid 'group'
    member     = Get-SchemaGuid 'member'
}

$name = $Account -replace '^.*\\', ''
$user = Get-ADUser -Identity $name
$sid = [System.Security.Principal.SecurityIdentifier] $user.SID

$R = [System.DirectoryServices.ActiveDirectoryRights]
$None = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
$Desc = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
$Allow = [System.Security.AccessControl.AccessControlType]::Allow
function New-Rule($rights, [guid] $objectType, $inheritance, [guid] $inheritedType = [guid]::Empty) {
    New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $rights, $Allow, $objectType, $inheritance, $inheritedType)
}

$plan = @(
    @{ DN = $GmsaOU; What = 'create/delete gMSAs'
       Rule = New-Rule ($R::CreateChild -bor $R::DeleteChild) $guid.gmsa $None },
    @{ DN = $GmsaOU; What = 'read/write msDS-GroupMSAMembership on gMSAs'
       Rule = New-Rule ($R::ReadProperty -bor $R::WriteProperty) $guid.membership $Desc $guid.gmsa },
    @{ DN = $GroupOU; What = 'create/delete groups'
       Rule = New-Rule ($R::CreateChild -bor $R::DeleteChild) $guid.group $None },
    @{ DN = $GroupOU; What = 'read/write member on groups'
       Rule = New-Rule ($R::ReadProperty -bor $R::WriteProperty) $guid.member $Desc $guid.group }
)
if ($KdsRead -and -not $Revoke) { Write-Warning '-KdsRead is not needed and grants nothing.' }
if ($KdsRead -and $Revoke) {
    $kds = "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,$($root.configurationNamingContext)"
    $plan += @(
        @{ DN = $kds; What = 'list the KDS root key container'
           Rule = New-Rule ($R::ListChildren -bor $R::ReadProperty) ([guid]::Empty) $None },
        @{ DN = $kds; What = 'read msKds-UseStartTime (only) on KDS root keys'
           Rule = New-Rule $R::ReadProperty (Get-SchemaGuid 'msKds-UseStartTime') $Desc (Get-SchemaGuid 'msKds-ProvRootKey') }
    )
}

foreach ($step in $plan) {
    $path = "AD:\$($step.DN)"
    $verb = if ($Revoke) { 'Revoke' } else { 'Grant' }
    if ($PSCmdlet.ShouldProcess($step.DN, "$verb $name : $($step.What)")) {
        $acl = Get-Acl -Path $path
        if ($Revoke) { [void] $acl.RemoveAccessRuleSpecific($step.Rule) } else { $acl.AddAccessRule($step.Rule) }
        Set-Acl -Path $path -AclObject $acl
        Write-Host "$verb ok: $($step.What) on $($step.DN)"
    }
}
