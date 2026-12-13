@echo off
rem Windows setup runs this as SYSTEM after the first boot, before anyone logs on.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Lab\windows-setup.ps1
