# The VMs of the 'enterprise' test stage (stages\50-enterprise.ps1), used by
# that stage and by New-PatchwrightLab.ps1 (-VM enterprise). Dot-sourced.
# They belong to this scenario alone: -VM enterprise deletes exactly these
# names and clones them again from the clean base disks. Keep it pure ASCII.
#
# Template = the New-PatchwrightLab.ps1 entry whose image and sizes a VM takes.
# Env = test or prod. Role = dc, db, web (one HA pair each) or other.

# Every VM of the scenario carries this in its Notes; a VM with one of the
# names but without it is never touched.
$EnterpriseNote = 'patchwright-lab: enterprise scenario'

$EnterpriseVms = @(
    @{ Name = 'pwe-t-dc1';     Env = 'test'; Role = 'dc';    Template = 'dc2';      Octet = 13; Os = 'Windows Server 2025' }
    @{ Name = 'pwe-t-dc2';     Env = 'test'; Role = 'dc';    Template = 'dc2';      Octet = 14; Os = 'Windows Server 2025' }
    @{ Name = 'pwe-t-db1';     Env = 'test'; Role = 'db';    Template = 'ubuntu';   Octet = 15; Os = 'Ubuntu 24.04 LTS' }
    @{ Name = 'pwe-t-db2';     Env = 'test'; Role = 'db';    Template = 'ubuntu';   Octet = 16; Os = 'Ubuntu 24.04 LTS' }
    @{ Name = 'pwe-t-web1';    Env = 'test'; Role = 'web';   Template = 'ol9';      Octet = 17; Os = 'Oracle Linux 9' }
    @{ Name = 'pwe-t-web2';    Env = 'test'; Role = 'web';   Template = 'ol9';      Octet = 18; Os = 'Oracle Linux 9' }
    @{ Name = 'pwe-p-dc1';     Env = 'prod'; Role = 'dc';    Template = 'dc2';      Octet = 31; Os = 'Windows Server 2025' }
    @{ Name = 'pwe-p-dc2';     Env = 'prod'; Role = 'dc';    Template = 'dc2';      Octet = 32; Os = 'Windows Server 2025' }
    @{ Name = 'pwe-p-db1';     Env = 'prod'; Role = 'db';    Template = 'ubuntu';   Octet = 33; Os = 'Ubuntu 24.04 LTS' }
    @{ Name = 'pwe-p-db2';     Env = 'prod'; Role = 'db';    Template = 'ubuntu';   Octet = 34; Os = 'Ubuntu 24.04 LTS' }
    @{ Name = 'pwe-p-web1';    Env = 'prod'; Role = 'web';   Template = 'ol9';      Octet = 35; Os = 'Oracle Linux 9' }
    @{ Name = 'pwe-p-web2';    Env = 'prod'; Role = 'web';   Template = 'ol9';      Octet = 36; Os = 'Oracle Linux 9' }
    @{ Name = 'pwe-p-ws2022';  Env = 'prod'; Role = 'other'; Template = 'win2022';  Octet = 37; Os = 'Windows Server 2022' }
    @{ Name = 'pwe-p-ws2019';  Env = 'prod'; Role = 'other'; Template = 'win2019';  Octet = 38; Os = 'Windows Server 2019' }
    @{ Name = 'pwe-p-debian';  Env = 'prod'; Role = 'other'; Template = 'debian12'; Octet = 39; Os = 'Debian 12' }
    @{ Name = 'pwe-p-alma';    Env = 'prod'; Role = 'other'; Template = 'alma9';    Octet = 40; Os = 'AlmaLinux 9' }
)
