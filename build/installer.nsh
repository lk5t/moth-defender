; Adds "Scan with Moth Defender" to the Explorer right-click menu for files and folders.
!macro customInstall
  WriteRegStr HKCU "Software\Classes\*\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKCU "Software\Classes\*\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKCU "Software\Classes\*\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
  WriteRegStr HKCU "Software\Classes\Directory\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKCU "Software\Classes\Directory\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKCU "Software\Classes\Directory\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
  WriteRegStr HKCU "Software\Classes\Drive\shell\MothDefender" "" "Scan with Moth Defender"
  WriteRegStr HKCU "Software\Classes\Drive\shell\MothDefender" "Icon" "$INSTDIR\${APP_EXECUTABLE_FILENAME},0"
  WriteRegStr HKCU "Software\Classes\Drive\shell\MothDefender\command" "" '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --scan "%1"'
!macroend

!macro customUnInstall
  DeleteRegKey HKCU "Software\Classes\*\shell\MothDefender"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\MothDefender"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\MothDefender"
!macroend
