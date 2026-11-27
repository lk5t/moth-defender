; Moth Defender installer hooks (electron-builder NSIS, per-machine install).
!include x64.nsh

!macro MothRegsvr32 ARGS
  ${If} ${FileExists} "$WINDIR\Sysnative\regsvr32.exe"
    ExecWait '"$WINDIR\Sysnative\regsvr32.exe" ${ARGS}'
  ${Else}
    ExecWait '"$SYSDIR\regsvr32.exe" ${ARGS}'
  ${EndIf}
!macroend

!macro customInit
  ; Stop the protection service so its files can be replaced during an update.
  nsExec::Exec 'sc.exe stop MothDefender'
  Sleep 3000
!macroend

!macro customInstall
  ; ---- Protection service: WinSW runs "Moth Defender.exe --service" as LocalSystem
  nsExec::Exec '"$INSTDIR\MothDefenderService.exe" uninstall'
  nsExec::ExecToLog '"$INSTDIR\MothDefenderService.exe" install'
  nsExec::ExecToLog '"$INSTDIR\MothDefenderService.exe" start'

  ; ---- AMSI script-scanning provider. A versioned copy is registered so an old DLL that is still
  ;      loaded in a running PowerShell can never block an update.
  ${If} ${FileExists} "$INSTDIR\resources\amsi\MothAmsi.dll"
    CreateDirectory "$INSTDIR\amsi"
    CopyFiles /SILENT "$INSTDIR\resources\amsi\MothAmsi.dll" "$INSTDIR\amsi\MothAmsi-${VERSION}.dll"
    !insertmacro MothRegsvr32 '/s "$INSTDIR\amsi\MothAmsi-${VERSION}.dll"'
  ${EndIf}

  ; ---- "Scan with Moth Defender" in the Explorer right-click menu (all users)
  WriteRegStr HKLM "Software\Classes\*\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKLM "Software\Classes\*\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKLM "Software\Classes\*\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
  WriteRegStr HKLM "Software\Classes\Directory\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKLM "Software\Classes\Directory\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKLM "Software\Classes\Directory\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
  WriteRegStr HKLM "Software\Classes\Drive\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKLM "Software\Classes\Drive\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKLM "Software\Classes\Drive\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
  ; Remove the per-user entries written by 1.0.x installers.
  DeleteRegKey HKCU "Software\Classes\*\shell\MothDefender"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\MothDefender"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\MothDefender"
!macroend

!macro customUnInstall
  ; Runs on uninstall AND before an update replaces files.
  nsExec::Exec '"$INSTDIR\MothDefenderService.exe" stop'
  nsExec::Exec '"$INSTDIR\MothDefenderService.exe" uninstall'

  ; Unregister every AMSI provider version; DLLs still loaded in running processes are deleted at reboot.
  FindFirst $0 $1 "$INSTDIR\amsi\MothAmsi-*.dll"
  ${DoWhile} $1 != ""
    !insertmacro MothRegsvr32 '/u /s "$INSTDIR\amsi\$1"'
    Delete /REBOOTOK "$INSTDIR\amsi\$1"
    FindNext $0 $1
  ${Loop}
  FindClose $0

  ; Remove the web-protection section from the hosts file.
  nsExec::Exec '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --cleanup'

  DeleteRegKey HKLM "Software\Classes\*\shell\MothDefender"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\MothDefender"
  DeleteRegKey HKLM "Software\Classes\Drive\shell\MothDefender"
!macroend
