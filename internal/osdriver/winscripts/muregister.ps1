# Included only by the SYSTEM workers: updates.ps1 runs in a remote
# session, where registering is refused, and must stay short enough for
# the cmd.exe command-line limit.

# Register-PWMicrosoftUpdate registers the Microsoft Update service.
# Flag 2 (asfAllowOnlineRegistration) registers it now. We deliberately do
# NOT pass 4 (asfRegisterServiceWithAU): that would make Microsoft Update
# the default for Automatic Updates, changing the device's own behaviour.
# Windows refuses this from a remote (WinRM/SSH) session on many builds,
# which is why the driver runs it as SYSTEM in a scheduled task.
function Register-PWMicrosoftUpdate {
    $sm = New-Object -ComObject Microsoft.Update.ServiceManager
    $sm.ClientApplicationID = 'Patchwright'
    [void]$sm.AddService2($PWMicrosoftUpdateServiceId, 2, '')
}
