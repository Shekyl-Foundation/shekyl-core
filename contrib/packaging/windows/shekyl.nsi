; The Windows installer. Built as `.github/workflows/gitian.yml` does:
;
;   makensis -DVERSION=<version> -DBIN_DIR=<dir holding shekyld.exe> \
;            -DLICENSE_FILE=<path>/LICENSE -DEXAMPLE_TOML=<path>/shekyld.example.toml \
;            -DOUTPUT_FILE=<path>/shekyl-setup.exe contrib/packaging/windows/shekyl.nsi
;
; makensis resolves a relative path against this script's directory, not
; the working directory, so the defaults below are spelled from here: the
; repository's LICENSE is three directories up (DC-F37).
!include "MUI2.nsh"
!include "StrFunc.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "nsDialogs.nsh"
!include "Sections.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "."
!endif
!ifndef LICENSE_FILE
  !define LICENSE_FILE "..\..\..\LICENSE"
!endif
!ifndef EXAMPLE_TOML
  !define EXAMPLE_TOML "..\..\..\docs\generated\shekyld.example.toml"
!endif
!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "shekyl-setup.exe"
!endif

; The node's services, as `shekyl-service-install` names them: one per
; network, `shekyld-<network>` (RPC_CHANNEL_RT_W14_PREFLIGHT.md D3). A test
; in that crate holds these names, the key and the stop's bound to its own.
!define DAEMON_SERVICE_PREFIX "shekyld-"
; The RPC tunnel's service, one per computer, its program, and its
; directory in ProgramData (D7).
!define TUNNEL_SERVICE "shekyl-rpc-tunnel"
!define TUNNEL_PROGRAM "shekyl-rpc-tunnel.exe"
!define TUNNEL_HOME "shekyl-tunnel"
!define SHEKYL_KEY "SOFTWARE\Shekyl"
!define RENDEZVOUS_KEY "SOFTWARE\Shekyl\Rendezvous"
; How long a stop may take before the upgrade gives up, as a removal waits
; (`STOP_WITHIN`), and how often a wait reads the service's state (`POLL`).
!define STOP_WITHIN_MS 120000
; How long a stopped service's process may still hold its files: the
; handler reports the stop before the process ends (D1), as a release
; waits for a process it ended (`END_WITHIN`).
!define END_WITHIN_MS 30000
!define POLL_MS 500

; Each network a node's service can run, in `Network::ALL`'s order.
!macro ForEachNetwork m
  !insertmacro ${m} mainnet
  !insertmacro ${m} testnet
  !insertmacro ${m} stagenet
  !insertmacro ${m} regtest
!macroend

; Each Shekyl service there can be, the nodes' and the tunnel's: `m` takes
; its id (the network, or `tunnel`), its name, the program it runs, and its
; directory in ProgramData, where its log is.
!macro NodeService net
  !insertmacro ${SERVICE_MACRO} ${net} "${DAEMON_SERVICE_PREFIX}${net}" "shekyld.exe" "shekyl\${net}"
!macroend
!macro ForEachService m
  !define SERVICE_MACRO ${m}
  !insertmacro ForEachNetwork NodeService
  !undef SERVICE_MACRO
  !insertmacro ${m} tunnel "${TUNNEL_SERVICE}" "${TUNNEL_PROGRAM}" "${TUNNEL_HOME}"
!macroend

; The service manager's values this script reads and passes (winsvc.h,
; winerror.h).
!define SC_MANAGER_CONNECT 0x0001
!define SERVICE_QUERY_STATUS 0x0004
!define SERVICE_START_AND_QUERY 0x0014
!define SERVICE_STOP_AND_QUERY 0x0024
!define SERVICE_CONTROL_STOP 1
!define SERVICE_STOPPED 1
!define SERVICE_START_PENDING 2
!define SERVICE_STOP_PENDING 3
!define SERVICE_RUNNING 4
!define ERROR_SERVICE_ALREADY_RUNNING 1056
!define ERROR_SERVICE_DOES_NOT_EXIST 1060
!define ERROR_SERVICE_CANNOT_ACCEPT_CTRL 1061
!define ERROR_SERVICE_NOT_ACTIVE 1062

Name "Shekyl ${VERSION}"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\Shekyl"
RequestExecutionLevel admin

; The service manager, read and driven through its own calls (advapi32),
; never through a tool's printed words, which Windows translates.
;
; Each function takes $SvcName and leaves its answer in the variables
; below; it uses $R0-$R9 and nothing a section holds.
Var SvcName
; 0: no such service is installed; -1: its state could not be read (an
; access failure is never read as "not installed"); else the service's
; current state.
Var SvcState
Var SvcCheckpoint
Var SvcHint
Var SvcError
; 1 when a stop or a start reached its state; else 0, with $SvcWhy.
Var SvcOk
Var SvcWhy

!macro SERVICE_FUNCTIONS un
; The status of the open service handle on the stack into $SvcState,
; $SvcCheckpoint and $SvcHint.
Function ${un}ReadStatus
  Exch $R5
  Push $R6
  Push $R7
  Push $R8
  Push $R9
  System::Call '*(i, i, i, i, i, i, i) p .R6'
  System::Call 'advapi32::QueryServiceStatus(p R5, p R6) i .R7 ?e'
  Pop $SvcError
  ${If} $R7 = 0
    StrCpy $SvcState -1
  ${Else}
    System::Call '*$R6(i, i .R7, i, i, i, i .R8, i .R9)'
    StrCpy $SvcState $R7
    StrCpy $SvcCheckpoint $R8
    StrCpy $SvcHint $R9
  ${EndIf}
  System::Free $R6
  Pop $R9
  Pop $R8
  Pop $R7
  Pop $R6
  Pop $R5
FunctionEnd

; Whether $SvcName is installed, and its state ($SvcState).
Function ${un}ServiceState
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i ${SC_MANAGER_CONNECT}) p .R0 ?e'
  Pop $SvcError
  ${If} $R0 P= 0
    StrCpy $SvcState -1
    Return
  ${EndIf}
  System::Call 'advapi32::OpenServiceW(p R0, w "$SvcName", i ${SERVICE_QUERY_STATUS}) p .R1 ?e'
  Pop $SvcError
  ${If} $R1 P<> 0
    Push $R1
    Call ${un}ReadStatus
    System::Call 'advapi32::CloseServiceHandle(p R1)'
  ${ElseIf} $SvcError = ${ERROR_SERVICE_DOES_NOT_EXIST}
    StrCpy $SvcState 0
  ${Else}
    StrCpy $SvcState -1
  ${EndIf}
  System::Call 'advapi32::CloseServiceHandle(p R0)'
FunctionEnd
!macroend
!insertmacro SERVICE_FUNCTIONS ""
!insertmacro SERVICE_FUNCTIONS "un."

; Stop $SvcName and wait, up to STOP_WITHIN_MS, for it to be stopped. A
; service still starting can refuse the stop
; (ERROR_SERVICE_CANNOT_ACCEPT_CTRL): it is sent again at each read until
; it is taken, within the same time. A stop already under way is waited
; for. The process is never ended: a node that does not stop in time keeps
; its binary, and the upgrade replaces nothing.
Function StopService
  StrCpy $SvcOk 0
  StrCpy $SvcWhy "Windows error"
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i ${SC_MANAGER_CONNECT}) p .R0 ?e'
  Pop $SvcError
  ${If} $R0 P= 0
    StrCpy $SvcWhy "Windows error $SvcError"
    Return
  ${EndIf}
  System::Call 'advapi32::OpenServiceW(p R0, w "$SvcName", i ${SERVICE_STOP_AND_QUERY}) p .R1 ?e'
  Pop $SvcError
  ${If} $R1 P= 0
    StrCpy $SvcWhy "Windows error $SvcError"
  ${Else}
    ; $R4: milliseconds waited; $R6: 1 once the stop was taken.
    StrCpy $R4 0
    StrCpy $R6 0
    ${Do}
      Push $R1
      Call ReadStatus
      ${If} $SvcState = ${SERVICE_STOPPED}
        StrCpy $SvcOk 1
        ${Break}
      ${ElseIf} $SvcState = -1
        StrCpy $SvcWhy "Windows error $SvcError"
        ${Break}
      ${EndIf}
      ${If} $R6 = 0
      ${AndIf} $SvcState <> ${SERVICE_STOP_PENDING}
        System::Call '*(i, i, i, i, i, i, i) p .R2'
        System::Call 'advapi32::ControlService(p R1, i ${SERVICE_CONTROL_STOP}, p R2) i .R3 ?e'
        Pop $SvcError
        System::Free $R2
        ${If} $R3 <> 0
        ${OrIf} $SvcError = ${ERROR_SERVICE_NOT_ACTIVE}
          StrCpy $R6 1
        ${ElseIf} $SvcError <> ${ERROR_SERVICE_CANNOT_ACCEPT_CTRL}
          StrCpy $SvcWhy "Windows error $SvcError"
          ${Break}
        ${EndIf}
      ${EndIf}
      ${If} $R4 >= ${STOP_WITHIN_MS}
        StrCpy $SvcWhy "it did not stop within two minutes"
        ${Break}
      ${EndIf}
      Sleep ${POLL_MS}
      IntOp $R4 $R4 + ${POLL_MS}
    ${Loop}
    System::Call 'advapi32::CloseServiceHandle(p R1)'
  ${EndIf}
  System::Call 'advapi32::CloseServiceHandle(p R0)'
FunctionEnd

; Start $SvcName and wait for it to run, for as long as its start makes
; progress, as `shekyl-service-install` waits: each new checkpoint starts
; the wait again, and a checkpoint not followed within the hint the service
; gave with it is a stall. The service manager's report before the process
; connected (checkpoint 0) is the manager's to end.
Function StartService
  StrCpy $SvcOk 0
  StrCpy $SvcWhy "Windows error"
  System::Call 'advapi32::OpenSCManagerW(p 0, p 0, i ${SC_MANAGER_CONNECT}) p .R0 ?e'
  Pop $SvcError
  ${If} $R0 P= 0
    StrCpy $SvcWhy "Windows error $SvcError"
    Return
  ${EndIf}
  System::Call 'advapi32::OpenServiceW(p R0, w "$SvcName", i ${SERVICE_START_AND_QUERY}) p .R1 ?e'
  Pop $SvcError
  ${If} $R1 P= 0
    StrCpy $SvcWhy "Windows error $SvcError"
  ${Else}
    System::Call 'advapi32::StartServiceW(p R1, i 0, p 0) i .R3 ?e'
    Pop $SvcError
    ${If} $R3 = 0
    ${AndIf} $SvcError <> ${ERROR_SERVICE_ALREADY_RUNNING}
      StrCpy $SvcWhy "Windows error $SvcError"
    ${Else}
      ; $R4: milliseconds since the last new checkpoint; $R5: that checkpoint.
      StrCpy $R4 0
      StrCpy $R5 -1
      ${Do}
        Push $R1
        Call ReadStatus
        ${If} $SvcState = ${SERVICE_RUNNING}
          StrCpy $SvcOk 1
          ${Break}
        ${ElseIf} $SvcState = ${SERVICE_STOPPED}
          StrCpy $SvcWhy "it stopped as it started"
          ${Break}
        ${ElseIf} $SvcState = -1
          StrCpy $SvcWhy "Windows error $SvcError"
          ${Break}
        ${EndIf}
        ${If} $SvcCheckpoint <> $R5
          StrCpy $R5 $SvcCheckpoint
          StrCpy $R4 0
        ${ElseIf} $SvcCheckpoint <> 0
        ${AndIf} $R4 > $SvcHint
          StrCpy $SvcWhy "its start stalled"
          ${Break}
        ${EndIf}
        Sleep ${POLL_MS}
        IntOp $R4 $R4 + ${POLL_MS}
      ${Loop}
    ${EndIf}
    System::Call 'advapi32::CloseServiceHandle(p R1)'
  ${EndIf}
  System::Call 'advapi32::CloseServiceHandle(p R0)'
FunctionEnd

; An upgrade stops each installed service before it replaces a binary, and
; starts again each one that was running or starting (RT-W14 D2). One the
; operator had stopped stays stopped.
!macro DeclareWasRunning id service program home
  Var WasRunning_${id}
!macroend
!insertmacro ForEachService DeclareWasRunning
; 1 when a node service, or the tunnel's, is installed: its process can
; hold its files after it reports SERVICE_STOPPED, whether this run stopped
; it or the operator did just before.
Var NodeInstalled
Var TunnelInstalled
!macro MarkInstalled id
  !if "${id}" == "tunnel"
    StrCpy $TunnelInstalled 1
  !else
    StrCpy $NodeInstalled 1
  !endif
!macroend

; Whether `file` opens for writing, into $R1 (left 1 when it does or
; is not there).
!macro OpensForWriting file
  ${If} ${FileExists} "${file}"
    ClearErrors
    FileOpen $R0 "${file}" a
    ${If} ${Errors}
      StrCpy $R1 0
    ${Else}
      FileClose $R0
    ${EndIf}
  ${EndIf}
!macroend

; Wait, up to END_WITHIN_MS, until the programs of the services installed
; open for writing: a stopped service's process can hold them a moment
; longer. With no service installed there is nothing to wait for. An upgrade
; waits before it replaces them, an uninstall before it deletes them.
!macro RELEASE_FUNCTION un
Function ${un}WaitReleased
  StrCpy $SvcOk 0
  StrCpy $R4 0
  ${Do}
    StrCpy $R1 1
    ${If} $NodeInstalled = 1
      !insertmacro OpensForWriting "$INSTDIR\shekyld.exe"
      !insertmacro OpensForWriting "$INSTDIR\tor\tor.exe"
    ${EndIf}
    ${If} $TunnelInstalled = 1
      !insertmacro OpensForWriting "$INSTDIR\${TUNNEL_PROGRAM}"
    ${EndIf}
    ${If} $R1 = 1
      StrCpy $SvcOk 1
      ${Break}
    ${ElseIf} $R4 >= ${END_WITHIN_MS}
      ${Break}
    ${EndIf}
    Sleep ${POLL_MS}
    IntOp $R4 $R4 + ${POLL_MS}
  ${Loop}
FunctionEnd
!macroend
!insertmacro RELEASE_FUNCTION ""
!insertmacro RELEASE_FUNCTION "un."

!macro StopForUpgrade id service program home
  StrCpy $WasRunning_${id} 0
  StrCpy $SvcName "${service}"
  Call ServiceState
  ${If} $SvcState = -1
    StrCpy $SvcWhy "its state could not be read (Windows error $SvcError)"
    Call AbortUpgrade
  ${ElseIf} $SvcState <> 0
    !insertmacro MarkInstalled ${id}
    ${If} $SvcState <> ${SERVICE_STOPPED}
      ${If} $SvcState = ${SERVICE_RUNNING}
      ${OrIf} $SvcState = ${SERVICE_START_PENDING}
        StrCpy $WasRunning_${id} 1
      ${EndIf}
      DetailPrint "Stopping the service $SvcName"
      Call StopService
      ${If} $SvcOk <> 1
        Call AbortUpgrade
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro StartAfterUpgrade id service program home
  ${If} $WasRunning_${id} = 1
    StrCpy $WasRunning_${id} 0
    StrCpy $SvcName "${service}"
    DetailPrint "Starting the service $SvcName"
    Call StartService
    ${If} $SvcOk <> 1
      ; Its directory as it finds it: in the ProgramData known folder.
      SetShellVarContext all
      StrCpy $R0 $APPDATA
      SetShellVarContext current
      DetailPrint "The service $SvcName did not start again: $SvcWhy."
      MessageBox MB_OK|MB_ICONEXCLAMATION "The service $SvcName did not start again: $SvcWhy.$\r$\n$\r$\nIts log, in $R0\${home}, says why." /SD IDOK
      SetErrorLevel 2
    ${EndIf}
  ${EndIf}
!macroend

Function StartServicesAfterUpgrade
  !insertmacro ForEachService StartAfterUpgrade
FunctionEnd

; An upgrade that replaces nothing: the services it stopped run again, and
; the install ends.
Function EndUpgrade
  Call StartServicesAfterUpgrade
  SetErrorLevel 2
  Abort
FunctionEnd

; A service that could not be stopped.
Function AbortUpgrade
  DetailPrint "The service $SvcName could not be stopped: $SvcWhy."
  MessageBox MB_OK|MB_ICONSTOP "The installer could not stop the service $SvcName: $SvcWhy.$\r$\n$\r$\nNothing was replaced. Stop the service, then run the installer again." /SD IDOK
  Call EndUpgrade
FunctionEnd

; A stopped service's process that still held its program.
Function AbortHeld
  DetailPrint "Shekyl's programs were still held 30 seconds after their services stopped."
  MessageBox MB_OK|MB_ICONSTOP "Shekyl's programs were still held 30 seconds after their services stopped.$\r$\n$\r$\nNothing was replaced. Run the installer again." /SD IDOK
  Call EndUpgrade
FunctionEnd

; While a service is installed, its registration names the installed
; program, so the directory is not offered: the upgrade goes where the
; service runs from.
!macro SkipIfServiceInstalled id service program home
  StrCpy $SvcName "${service}"
  Call ServiceState
  ${If} $SvcState <> 0
    Abort
  ${EndIf}
!macroend

Function DirectoryPre
  !insertmacro ForEachService SkipIfServiceInstalled
FunctionEnd

; A folder outside Program Files may be writable by other accounts, who
; could then replace Shekyl's programs, including ones the installer and
; uninstaller run as an administrator. The operator is warned once, before
; anything is extracted, and may go on; a silent install goes on. Either
; writes the warning to ${SETUP_LOG} (Rick, 2026-12-16). Program Files' own
; permissions let only administrators write there.
; The install's warnings, in the install folder; the uninstaller deletes it.
!define SETUP_LOG "setup.log"
!define OUTSIDE_WARNING "Other accounts on this computer may be able to replace Shekyl's programs in $INSTDIR, including ones the installer and uninstaller run as an administrator. Only administrators can write in Program Files."
Var OutsideWarned

; $R0: 1 when $INSTDIR is outside both Program Files folders.
Function OutsideProgramFiles
  StrCpy $R0 1
  ${ForEach} $R1 1 2 + 1
    ${If} $R1 = 1
      StrCpy $R2 "$PROGRAMFILES64\"
    ${Else}
      StrCpy $R2 "$PROGRAMFILES32\"
    ${EndIf}
    StrLen $R3 $R2
    StrCpy $R4 "$INSTDIR\" $R3
    ${If} $R4 == $R2
      StrCpy $R0 0
    ${EndIf}
  ${Next}
FunctionEnd

Function DirectoryLeave
  StrCpy $OutsideWarned 0
  Call OutsideProgramFiles
  ${If} $R0 = 1
    MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "${OUTSIDE_WARNING}$\r$\n$\r$\nInstall there anyway?" IDYES outside_chosen
    Abort
    outside_chosen:
    StrCpy $OutsideWarned 1
  ${EndIf}
FunctionEnd

; A service registered by another folder's shekyl-cli.exe runs that
; folder's program: an upgrade here would replace files the service
; does not run. The installer is refused before anything changes, silent
; or not; the service is removed by the shekyl-cli.exe it was installed
; with. The registration is `"<folder>\<program>" --service ...`
; (shekyl-service-install's `Plan::command_line`).
!macro RefuseServiceElsewhere id service program home
  StrCpy $SvcName "${service}"
  ; A node's removal names its network, as the CLI's own commands do;
  ; without it, the command is mainnet's service. The tunnel's is one.
  !if "${id}" == "tunnel"
    StrCpy $R5 "shekyl-cli service tunnel remove"
  !else if "${id}" == "mainnet"
    StrCpy $R5 "shekyl-cli service daemon remove"
  !else
    StrCpy $R5 "shekyl-cli --network ${id} service daemon remove"
  !endif
  Call ServiceState
  ${If} $SvcState > 0
    ReadRegStr $R1 HKLM "SYSTEM\CurrentControlSet\Services\$SvcName" "ImagePath"
    StrCpy $R2 '"$INSTDIR\${program}" '
    StrLen $R3 $R2
    StrCpy $R4 $R1 $R3
    ${If} $R4 != $R2
      MessageBox MB_OK|MB_ICONSTOP "The service $SvcName runs$\r$\n$\r$\n$R1$\r$\n$\r$\nand not the ${program} in $INSTDIR, where this installer puts Shekyl, so nothing was changed. Remove that service with the shekyl-cli.exe beside its ${program} ($R5), then run the installer again." /SD IDOK
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
!macroend

; The "Run the node as a service" page (RT-W14 D4): the network the service
; runs, and the fingerprint of the wallet key it lets in, never a key. It is
; filled in only when the installer runs as the person logged in: under UAC
; the elevated account can be another administrator, whose key it would
; otherwise read. It never creates a key.
Var ServiceNetwork
Var Fingerprint
Var OwnAccount
Var CliReady
Var NetworkList
Var FingerprintField

; $OwnAccount: 1 when this process runs as the session's logged-in person.
Function ReadOwnAccount
  StrCpy $OwnAccount 0
  System::Call 'secur32::GetUserNameExW(i 2, w .R0, *i ${NSIS_MAX_STRLEN}) i .R1'
  ${If} $R1 = 0
    Return
  ${EndIf}
  System::Call 'wtsapi32::WTSQuerySessionInformationW(p 0, i -1, i 7, *p .R2, *i .R3) i .R1'
  ${If} $R1 = 0
    Return
  ${EndIf}
  System::Call 'kernel32::lstrcpynW(w .R4, p R2, i ${NSIS_MAX_STRLEN})'
  System::Call 'wtsapi32::WTSFreeMemory(p R2)'
  System::Call 'wtsapi32::WTSQuerySessionInformationW(p 0, i -1, i 5, *p .R2, *i .R3) i .R1'
  ${If} $R1 = 0
    Return
  ${EndIf}
  System::Call 'kernel32::lstrcpynW(w .R5, p R2, i ${NSIS_MAX_STRLEN})'
  System::Call 'wtsapi32::WTSFreeMemory(p R2)'
  ${If} $R5 != ""
  ${AndIf} "$R4\$R5" == $R0
    StrCpy $OwnAccount 1
  ${EndIf}
FunctionEnd


; Shekyl is 64-bit only, and the installer itself is a 32-bit program: on
; 64-bit Windows its HKLM writes are redirected into the 32-bit view
; (`SOFTWARE\WOW6432Node\...`) unless it selects the 64-bit view, which
; is where Windows Error Reporting reads `ExcludedApplications` for a
; 64-bit `shekyld.exe` and where the uninstaller must find the keys again
; (DC-F36). `SetRegView` does not reach `InstallDirRegKey`, so the install
; directory is read here instead. A 32-bit Windows cannot run the daemon
; and is refused.
Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Shekyl is 64-bit only; this Windows is 32-bit."
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $0 HKLM "${SHEKYL_KEY}" "InstallDir"
  StrCmp $0 "" +2
    StrCpy $INSTDIR $0
  !insertmacro ForEachService RefuseServiceElsewhere
  StrCpy $ServiceNetwork "mainnet"
  Call ReadOwnAccount
FunctionEnd

; An install that failed, a file it could not replace included, starts
; again the services it stopped.
Function .onInstFailed
  Call StartServicesAfterUpgrade
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; Shekyl's icon on the installer, the uninstaller, the Start Menu
; shortcuts and the Apps entry: shekyl-web's shekyl_icon_v2.svg at 40 to
; 256 px, and shekyl-icon-small.svg, its bolder small-size drawing, at 16
; to 32 px. makensis reads it from this script's folder, where it runs.
!define SHEKYL_ICON "shekyl.ico"
!define MUI_ICON "${SHEKYL_ICON}"
!define MUI_UNICON "${SHEKYL_ICON}"
!define MUI_ABORTWARNING
; The install's log stays up until the operator moves on, open: it holds
; each service stopped and started again, and shekyl-cli's words, which the
; boxes point to.
!define MUI_FINISHPAGE_NOAUTOCLOSE
ShowInstDetails show
ShowUninstDetails show

!insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!define MUI_PAGE_CUSTOMFUNCTION_PRE DirectoryPre
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE DirectoryLeave
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
Page custom ServicePage ServicePageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

${StrStr}

Section "Shekyl Core (required)" SecCore
  SectionIn RO
  ; The folder's warning, when the directory page did not give it: a silent
  ; install, or an upgrade, whose folder was chosen before.
  Call OutsideProgramFiles
  ${If} $R0 = 1
    DetailPrint "${OUTSIDE_WARNING}"
    ${If} $OutsideWarned <> 1
      MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "${OUTSIDE_WARNING}$\r$\n$\r$\nInstall there anyway?" /SD IDYES IDYES outside_kept
      DetailPrint "Nothing was installed."
      SetErrorLevel 2
      Abort
      outside_kept:
    ${EndIf}
    ; A silent install keeps no details: the warning is also written to
    ; ${SETUP_LOG}, the log a scripted install reads.
    CreateDirectory "$INSTDIR"
    ClearErrors
    FileOpen $R1 "$INSTDIR\${SETUP_LOG}" w
    ${IfNot} ${Errors}
      FileWrite $R1 "${OUTSIDE_WARNING}$\r$\n"
      FileClose $R1
    ${EndIf}
  ${Else}
    Delete "$INSTDIR\${SETUP_LOG}"
  ${EndIf}
  ; A running service holds its program open, and a node Tor's: each is
  ; stopped before anything is replaced, and started again at the end.
  !insertmacro ForEachService StopForUpgrade
  Call WaitReleased
  ${If} $SvcOk <> 1
    Call AbortHeld
  ${EndIf}
  SetOutPath "$INSTDIR"

  ; What the Windows archive ships (rust/xtask/matrix.toml): the daemon,
  ; the wallet, the wallet RPC and the RPC tunnel.
  File "${BIN_DIR}\shekyld.exe"
  File "${BIN_DIR}\shekyl-cli.exe"
  File "${BIN_DIR}\shekyl-wallet-rpc.exe"
  File "${BIN_DIR}\shekyl-rpc-tunnel.exe"
  ; The rendered example settings file, every option commented out
  ; (INPUT_GRAMMAR.md IG-Q64). A daemon run as the user has no machine-wide
  ; settings path: it reads %LOCALAPPDATA%\Shekyl\shekyld-<network>.toml,
  ; and no file there means the defaults. This is the reference to copy from.
  File "${EXAMPLE_TOML}"
  File "${SHEKYL_ICON}"

  ; The pinned Tor, where the daemon looks for it on Windows: `tor\` beside
  ; shekyld.exe (shekyl-tor-control-client, BESIDE_TOR_DIR). The default
  ; `tor = managed` runs it, so a daemon installed without it has no Tor.
  ; The daemon refuses a tor directory holding anything but the pinned
  ; files, so an earlier release's directory goes first, and its licences
  ; with it.
  RMDir /r "$INSTDIR\tor"
  RMDir /r "$INSTDIR\tor-licenses"
  SetOutPath "$INSTDIR\tor"
  File "${BIN_DIR}\tor\tor.exe"
  SetOutPath "$INSTDIR\tor-licenses"
  File /r "${BIN_DIR}\tor-licenses\*"
  SetOutPath "$INSTDIR"

  WriteRegStr HKLM "${SHEKYL_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "DisplayName" "Shekyl ${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "DisplayIcon" "$INSTDIR\shekyl.ico"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "Publisher" "Shekyl Foundation"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "URLInfoAbout" "https://shekyl.org"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl" \
    "NoRepair" 1

  ; Windows Error Reporting reports a faulting process and offers to send
  ; its memory. Every program installed here forbids its own dumps from
  ; inside (DAEMON_CONFIG_CUTOVER.md DC-Q21, DC-F38): its first statement,
  ; shekyl_process::start, hardens the process and installs the panic hook,
  ; and the hook and the top-level exception filter end the process before
  ; WER's fault path runs. What they cannot reach is a fail-fast the process
  ; does not route (an allocation failure's abort, OS-heap corruption, a
  ; C++ /GS check). For those this value, the one WerAddExcludedApplication
  ; writes, is the backstop: it excludes the name from WER's *reporting*, so
  ; no report leaves the machine. The wallet and the wallet RPC hold the
  ; wallet's keys and password in memory and the tunnel its channel key, so
  ; each is excluded beside the daemon. It does not stop a machine-wide
  ; LocalDumps policy (`...\Windows Error Reporting\LocalDumps`) writing a
  ; dump of those cases; the operator guide says so. WER is a per-machine
  ; setting, so it is written here, where the installer already holds the
  ; machine, in the 64-bit view (.onInit).
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" \
    "shekyld.exe" 1
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" \
    "shekyl-cli.exe" 1
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" \
    "shekyl-wallet-rpc.exe" 1
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" \
    "shekyl-rpc-tunnel.exe" 1

  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

; The system PATH, read and written through the registry's own calls,
; in buffers sized to the value. An NSIS string holds 1023 characters: a
; longer PATH read into one comes back empty, and one near the limit is
; cut when an entry is appended. Either was then written back as the
; whole PATH, which wiped the machine's PATH on a Windows host. Here the
; PATH is never held in an NSIS string. Its entries are split on `;` and
; matched whole, ignoring case and one trailing backslash, and a PATH
; that cannot be read is never written. The value keeps its type. A test
; build may point PATH_ROOT and PATH_KEY at HKCU's copy.
!ifndef PATH_ROOT
  !define PATH_ROOT 0x80000002
!endif
!ifndef PATH_KEY
  !define PATH_KEY "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
!endif
!define KEY_QUERY_AND_SET 0x0003
; HWND_BROADCAST and WM_SETTINGCHANGE are WinMessages.nsh's.
!define SMTO_ABORTIFHUNG 0x0002
!define PATH_REG_SZ 1
!define PATH_REG_EXPAND_SZ 2
Var PathKey
Var PathType
; The value, with room for an entry appended to it.
Var PathBuf
; The value's entries but $INSTDIR, joined by `;`.
Var PathOut
; How many entries are $INSTDIR.
Var PathFound
; Why the PATH was not read or written; empty when it was.
Var PathWhy

!macro PATH_FUNCTIONS un
; Open the PATH, read it, and walk its entries into $PathFound and
; $PathOut. Uses $R0-$R8. ${un}ClosePath releases what it took.
Function ${un}ReadPath
  StrCpy $PathWhy ""
  StrCpy $PathKey 0
  StrCpy $PathBuf 0
  StrCpy $PathOut 0
  StrCpy $PathFound 0
  System::Call 'advapi32::RegOpenKeyExW(p ${PATH_ROOT}, w "${PATH_KEY}", i 0, i ${KEY_QUERY_AND_SET}, *p .R0) i .R1'
  ${If} $R1 <> 0
    StrCpy $PathWhy "Windows error $R1"
    Return
  ${EndIf}
  StrCpy $PathKey $R0
  System::Call 'advapi32::RegQueryValueExW(p $PathKey, w "Path", p 0, *i .R2, p 0, *i .R3) i .R1'
  ${If} $R1 <> 0
    StrCpy $PathWhy "Windows error $R1"
    Return
  ${EndIf}
  ${If} $R2 <> ${PATH_REG_SZ}
  ${AndIf} $R2 <> ${PATH_REG_EXPAND_SZ}
    StrCpy $PathWhy "it is not a string (type $R2)"
    Return
  ${EndIf}
  StrCpy $PathType $R2
  ; The value's bytes, then room for ";$INSTDIR" and a terminator.
  StrLen $R4 $INSTDIR
  IntOp $R4 $R4 + 2
  IntOp $R4 $R4 * 2
  IntOp $R4 $R4 + $R3
  System::Alloc $R4
  Pop $PathBuf
  System::Alloc $R4
  Pop $PathOut
  ${If} $PathBuf = 0
  ${OrIf} $PathOut = 0
    StrCpy $PathWhy "no memory for it"
    Return
  ${EndIf}
  System::Call 'advapi32::RegQueryValueExW(p $PathKey, w "Path", p 0, *i .R2, p $PathBuf, *iR3R3) i .R1'
  ${If} $R1 <> 0
    StrCpy $PathWhy "Windows error $R1"
    Return
  ${ElseIf} $R2 <> $PathType
    StrCpy $PathWhy "its type changed while it was read"
    Return
  ${EndIf}
  ; $R1: the entry; $R2: the `;` after it, or 0; $R7: entries kept.
  StrCpy $R1 $PathBuf
  StrCpy $R7 0
  ${Do}
    System::Call 'shlwapi::StrChrW(p R1, i 59) p .R2'
    ${If} $R2 P<> 0
      System::Call '*$R2(&i2 0)'
    ${EndIf}
    System::Call 'kernel32::lstrcpynW(w .R6, p R1, i ${NSIS_MAX_STRLEN})'
    StrCpy $R8 $R6 1 -1
    ${If} $R8 == "\"
      StrCpy $R6 $R6 -1
    ${EndIf}
    ${If} $R6 == $INSTDIR
      IntOp $PathFound $PathFound + 1
    ${Else}
      ${If} $R7 > 0
        System::Call 'kernel32::lstrcatW(p $PathOut, w ";")'
      ${EndIf}
      System::Call 'kernel32::lstrcatW(p $PathOut, p R1)'
      IntOp $R7 $R7 + 1
    ${EndIf}
    ${If} $R2 P= 0
      ${Break}
    ${EndIf}
    System::Call '*$R2(&i2 59)'
    IntPtrOp $R1 $R2 + 2
  ${Loop}
FunctionEnd

; Write the string at the pointer on the stack as the PATH, with its type,
; and tell running programs the environment changed. $PathWhy says why
; it was not written.
Function ${un}WritePath
  Exch $R0
  System::Call 'kernel32::lstrlenW(p R0) i .R1'
  IntOp $R1 $R1 + 1
  IntOp $R1 $R1 * 2
  System::Call 'advapi32::RegSetValueExW(p $PathKey, w "Path", i 0, i $PathType, p R0, i R1) i .R1'
  ${If} $R1 <> 0
    StrCpy $PathWhy "Windows error $R1"
  ${Else}
    System::Call 'user32::SendMessageTimeoutW(p ${HWND_BROADCAST}, i ${WM_SETTINGCHANGE}, p 0, w "Environment", i ${SMTO_ABORTIFHUNG}, i 5000, *p .R1)'
  ${EndIf}
  Pop $R0
FunctionEnd

Function ${un}ClosePath
  ${If} $PathBuf <> 0
    System::Free $PathBuf
    StrCpy $PathBuf 0
  ${EndIf}
  ${If} $PathOut <> 0
    System::Free $PathOut
    StrCpy $PathOut 0
  ${EndIf}
  ${If} $PathKey <> 0
    System::Call 'advapi32::RegCloseKey(p $PathKey)'
    StrCpy $PathKey 0
  ${EndIf}
FunctionEnd
!macroend
!insertmacro PATH_FUNCTIONS ""
!insertmacro PATH_FUNCTIONS "un."

Section "Add to PATH" SecPath
  Call ReadPath
  ${If} $PathWhy != ""
    DetailPrint "The system PATH was not changed: it could not be read ($PathWhy)."
  ${ElseIf} $PathFound > 0
    DetailPrint "$INSTDIR is on the system PATH already."
  ${Else}
    System::Call 'kernel32::lstrlenW(p $PathBuf) i .R0'
    ${If} $R0 > 0
      System::Call 'kernel32::lstrcatW(p $PathBuf, w ";")'
    ${EndIf}
    System::Call 'kernel32::lstrcatW(p $PathBuf, w "$INSTDIR")'
    Push $PathBuf
    Call WritePath
    ${If} $PathWhy != ""
      DetailPrint "The system PATH was not changed: it could not be written ($PathWhy)."
    ${Else}
      DetailPrint "$INSTDIR was added to the system PATH."
    ${EndIf}
  ${EndIf}
  Call ClosePath
SectionEnd

; The shortcuts in the Start Menu of the context current at the call.
; "Shekyl CLI Wallet.lnk" is an earlier installer's, made when the archive
; shipped no shekyl-cli.exe, under the name it was created with; the wallet
; is a console program, run from a terminal (the PATH section).
!macro DeleteShortcuts
  Delete "$SMPROGRAMS\Shekyl\Shekyl Daemon.lnk"
  Delete "$SMPROGRAMS\Shekyl\Shekyl CLI Wallet.lnk"
  Delete "$SMPROGRAMS\Shekyl\Uninstall.lnk"
  RMDir "$SMPROGRAMS\Shekyl"
!macroend

; The shortcuts go in the Start Menu every account sees. The account that
; approves the elevation can be another administrator, whose own Start Menu
; the person installing never sees. An earlier installer put them in the
; elevated account's own menu; installing over it removes them there.
Section "Start Menu Shortcuts" SecShortcuts
  SetShellVarContext current
  !insertmacro DeleteShortcuts
  SetShellVarContext all
  CreateDirectory "$SMPROGRAMS\Shekyl"
  CreateShortCut "$SMPROGRAMS\Shekyl\Shekyl Daemon.lnk" "$INSTDIR\shekyld.exe" "" "$INSTDIR\shekyl.ico"
  CreateShortCut "$SMPROGRAMS\Shekyl\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  SetShellVarContext current
SectionEnd

; The node as the network's Windows service, through `shekyl-cli service
; daemon install` (RT-W14 D2): its steps, refusals and undo are
; `shekyl-service-install`'s, and its words are shown as it says them. An
; upgrade keeps a service that is installed.
Section /o "Run the node as a service" SecService
  StrCpy $SvcName "${DAEMON_SERVICE_PREFIX}$ServiceNetwork"
  Call ServiceState
  ${If} $SvcState = -1
    MessageBox MB_OK|MB_ICONSTOP "The installer could not read whether the service $SvcName is installed (Windows error $SvcError), so it did not install it." /SD IDOK
    SetErrorLevel 2
    Return
  ${ElseIf} $SvcState <> 0
    DetailPrint "The service $SvcName is installed; it was kept."
    Return
  ${EndIf}
  StrCpy $0 '"$INSTDIR\shekyl-cli.exe"'
  ${If} $ServiceNetwork != "mainnet"
    StrCpy $0 "$0 --network $ServiceNetwork"
  ${EndIf}
  StrCpy $0 "$0 service daemon install"
  ${If} $Fingerprint != ""
    StrCpy $0 "$0 --rpc-client-fingerprint $Fingerprint"
  ${EndIf}
  DetailPrint "Installing the node as the service $SvcName"
  ; Its words go to the details a line at a time: an NSIS string holds 1023
  ; characters, and the words, one line for each path others can write,
  ; can run past that. The box says how it ended and points to them.
  nsExec::ExecToLog $0
  Pop $1
  ; 0: the service runs, the fingerprint given enrolled; 3: it runs, but
  ; the fingerprint was not enrolled, and the words carry the command that
  ; enrolls it; anything else: nothing was installed (IG-Q123).
  ; The box comes on success too: the words say whether a key was let in
  ; and name a data home found in place and moved aside.
  ${If} $1 == "0"
    MessageBox MB_OK|MB_ICONINFORMATION "The node runs as the service $SvcName.$\r$\n$\r$\nThe installer's details say whether your wallet's key was let in, and name anything else you need to know." /SD IDOK
    Return
  ${ElseIf} $1 == "3"
    MessageBox MB_OK|MB_ICONEXCLAMATION "The node runs as the service $SvcName, but your wallet's key was not let in.$\r$\n$\r$\nThe installer's details say why, and give the command that lets it in." /SD IDOK
  ${Else}
    MessageBox MB_OK|MB_ICONSTOP "The node was not installed as a service.$\r$\n$\r$\nThe installer's details say why." /SD IDOK
  ${EndIf}
  SetErrorLevel 2
SectionEnd

Section "-StartServices"
  Call StartServicesAfterUpgrade
SectionEnd

; Whether the text on the stack is a fingerprint: 64 hexadecimal characters.
Function IsFingerprint
  Exch $R0
  Push $R1
  Push $R2
  Push $R3
  StrCpy $R3 0
  StrLen $R1 $R0
  ${If} $R1 = 64
    StrCpy $R3 1
    ${For} $R1 0 63
      StrCpy $R2 $R0 1 $R1
      ${StrStr} $R2 "0123456789abcdefABCDEF" $R2
      ${If} $R2 == ""
        StrCpy $R3 0
        ${Break}
      ${EndIf}
    ${Next}
  ${EndIf}
  StrCpy $R0 $R3
  Pop $R3
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

; $Fingerprint: this account's key's on $ServiceNetwork, as `rpc key show`
; prints it, when the installer runs as the person and the key is there;
; else empty. The shekyl-cli.exe this installer carries runs from
; $PLUGINSDIR, which NSIS restricts to the elevated account.
Function ReadOwnFingerprint
  StrCpy $Fingerprint ""
  ${If} $OwnAccount <> 1
    Return
  ${EndIf}
  ${If} $CliReady <> 1
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "${BIN_DIR}\shekyl-cli.exe"
    StrCpy $CliReady 1
  ${EndIf}
  StrCpy $R0 '"$PLUGINSDIR\shekyl-cli.exe"'
  ${If} $ServiceNetwork != "mainnet"
    StrCpy $R0 "$R0 --network $ServiceNetwork"
  ${EndIf}
  nsExec::ExecToStack "$R0 rpc key show"
  Pop $R1
  Pop $R2
  ${If} $R1 == "0"
    StrCpy $R2 $R2 64
    Push $R2
    Call IsFingerprint
    Pop $R3
    ${If} $R3 = 1
      StrCpy $Fingerprint $R2
    ${EndIf}
  ${EndIf}
FunctionEnd

Function ServicePage
  ${IfNot} ${SectionIsSelected} ${SecService}
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "Run the node as a service" "The network it runs, and the wallet it lets in."
  nsDialogs::Create 1018
  Pop $R0
  ${If} $R0 == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 20u "The node starts with Windows, under its own account, and serves every wallet on this computer that it lets in. The network it runs:"
  Pop $R0
  ${NSD_CreateDropList} 0 22u 40% 60u ""
  Pop $NetworkList
  ${NSD_CB_AddString} $NetworkList "mainnet"
  ${NSD_CB_AddString} $NetworkList "testnet"
  ${NSD_CB_AddString} $NetworkList "stagenet"
  ${NSD_CB_SelectString} $NetworkList $ServiceNetwork
  ${NSD_OnChange} $NetworkList ServiceNetworkChanged
  ${NSD_CreateLabel} 0 44u 100% 20u "The fingerprint of the wallet key it lets in, as the wallet shows it. Leave it empty to let no wallet in now."
  Pop $R0
  ${If} $Fingerprint == ""
    Call ReadOwnFingerprint
  ${EndIf}
  ${NSD_CreateText} 0 66u 100% 12u $Fingerprint
  Pop $FingerprintField
  ${If} $OwnAccount = 1
    ${NSD_CreateLabel} 0 84u 100% 30u "Filled in with your key for this network when you have one. The wallet shows it in Settings, under Daemon Connection."
  ${Else}
    ${NSD_CreateLabel} 0 84u 100% 30u "The installer runs as another administrator, so it cannot read your key. Your wallet shows its fingerprint in Settings, under Daemon Connection."
  ${EndIf}
  Pop $R0
  nsDialogs::Show
FunctionEnd

Function ServiceNetworkChanged
  Pop $R0
  ${NSD_GetText} $NetworkList $ServiceNetwork
  ${If} $OwnAccount = 1
    Call ReadOwnFingerprint
    ${NSD_SetText} $FingerprintField $Fingerprint
  ${EndIf}
FunctionEnd

Function ServicePageLeave
  ${NSD_GetText} $NetworkList $ServiceNetwork
  ${NSD_GetText} $FingerprintField $Fingerprint
  ${If} $Fingerprint != ""
    Push $Fingerprint
    Call IsFingerprint
    Pop $R0
    ${If} $R0 <> 1
      MessageBox MB_OK|MB_ICONEXCLAMATION "A fingerprint is 64 hexadecimal characters, as the wallet shows it. Leave it empty to let no wallet in now."
      Abort
    ${EndIf}
  ${EndIf}
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "The Shekyl daemon and its pinned Tor, the wallet, the wallet RPC, and the RPC tunnel."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecPath} "Add Shekyl installation directory to the system PATH."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecShortcuts} "Create Start Menu shortcuts."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecService} "Run the node as a Windows service: it starts with Windows, under its own account."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; Each installed node service is removed first, by the shekyl-cli.exe it
; was installed with. One that is not removed stops the uninstall: a
; service left registered would point at a deleted binary. A network's
; rendezvous key left without its service (an install undone part way) is
; removed the same way, so the next install does not meet it. A network's
; data directory is deleted with it only when the operator says so; a
; silent uninstall keeps it. The uninstaller asks for every data directory
; there, a service's or one an earlier uninstall kept: some of its files
; only the service's account may open, and an administrator's takeown and
; icacls do not free them (a Windows host, 2026-12-16), so a kept
; directory is deleted later by `service daemon remove --data`, which
; needs no service installed.
!macro RemoveService net
  StrCpy $SvcName "${DAEMON_SERVICE_PREFIX}${net}"
  Call un.ServiceState
  ${If} $SvcState = -1
    MessageBox MB_OK|MB_ICONSTOP "The uninstaller could not read whether the service $SvcName is installed (Windows error $SvcError). Nothing more was removed." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  ; The data home as the node and shekyl-cli find it: the ProgramData
  ; known folder.
  SetShellVarContext all
  StrCpy $R0 "$APPDATA\shekyl\${net}"
  SetShellVarContext current
  StrCpy $3 ""
  !if "${net}" == "mainnet"
    !define KEPT_DATA_REMOVE "shekyl-cli service daemon remove --data"
  !else
    !define KEPT_DATA_REMOVE "shekyl-cli --network ${net} service daemon remove --data"
  !endif
  ${If} ${FileExists} "$R0"
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Delete the node's ${net} data in $R0 as well?$\r$\n$\r$\nIt holds the chain the node downloaded and the node's own keys, not your wallets. Kept, a later install uses it again. To delete it later, install Shekyl and run, as an administrator: ${KEPT_DATA_REMOVE}" /SD IDNO IDNO +2
    StrCpy $3 " --data"
  ${EndIf}
  !undef KEPT_DATA_REMOVE
  ; $4: 1 when the network's rendezvous key is there (EnumRegKey sets the
  ; error flag for a key that is not).
  ClearErrors
  EnumRegKey $4 HKLM "${RENDEZVOUS_KEY}\${net}" 0
  ${If} ${Errors}
    StrCpy $4 0
  ${Else}
    StrCpy $4 1
  ${EndIf}
  ${If} $SvcState <> 0
  ${OrIf} $3 != ""
  ${OrIf} $4 = 1
    !if "${net}" == "mainnet"
      StrCpy $0 '"$INSTDIR\shekyl-cli.exe"'
    !else
      StrCpy $0 '"$INSTDIR\shekyl-cli.exe" --network ${net}'
    !endif
    ${If} $SvcState <> 0
      !insertmacro MarkInstalled ${net}
      DetailPrint "Removing the service $SvcName"
    ${ElseIf} $4 = 1
      DetailPrint "Removing the service $SvcName's registry key"
    ${EndIf}
    ${If} $3 != ""
      DetailPrint "Deleting the node's ${net} data"
    ${EndIf}
    ; Its words go to the details a line at a time, as the install's do.
    nsExec::ExecToLog "$0 service daemon remove$3"
    Pop $1
    ${If} $1 != "0"
      MessageBox MB_OK|MB_ICONSTOP "The node's ${net} service or data was not removed, so nothing more was.$\r$\n$\r$\nThe uninstaller's details say why." /SD IDOK
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
!macroend

; The tunnel's service goes the same way, and its directory only when the
; operator says so. It holds the tunnel's key and settings, and a kept key
; keeps its enrollment on the node.
Function un.RemoveTunnel
  StrCpy $SvcName "${TUNNEL_SERVICE}"
  Call un.ServiceState
  ${If} $SvcState = -1
    MessageBox MB_OK|MB_ICONSTOP "The uninstaller could not read whether the service $SvcName is installed (Windows error $SvcError). Nothing more was removed." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  SetShellVarContext all
  StrCpy $R0 "$APPDATA\${TUNNEL_HOME}"
  SetShellVarContext current
  StrCpy $3 ""
  ${If} ${FileExists} "$R0"
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Delete the RPC tunnel's key and settings in $R0 as well?$\r$\n$\r$\nKept, a later install uses them again. Deleted, the node still holds the key's enrollment until its operator removes it. To delete them later, install Shekyl and run, as an administrator: shekyl-cli service tunnel remove --data" /SD IDNO IDNO +2
    StrCpy $3 " --data"
  ${EndIf}
  ${If} $SvcState <> 0
  ${OrIf} $3 != ""
    ${If} $SvcState <> 0
      !insertmacro MarkInstalled tunnel
      DetailPrint "Removing the service $SvcName"
    ${EndIf}
    ${If} $3 != ""
      DetailPrint "Deleting the RPC tunnel's key and settings"
    ${EndIf}
    nsExec::ExecToLog '"$INSTDIR\shekyl-cli.exe" service tunnel remove$3'
    Pop $1
    ${If} $1 != "0"
      MessageBox MB_OK|MB_ICONSTOP "The RPC tunnel's service or its files were not removed, so nothing more was.$\r$\n$\r$\nThe uninstaller's details say why." /SD IDOK
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
FunctionEnd

Section "Uninstall"
  Call un.RemoveTunnel
  !insertmacro ForEachNetwork RemoveService
  ; A removed service's process can hold its program a moment after it
  ; reports stopped; nothing is deleted until they are free, so a failed
  ; wait leaves shekyl-cli.exe and the uninstaller to run again.
  Call un.WaitReleased
  ${If} $SvcOk <> 1
    MessageBox MB_OK|MB_ICONSTOP "Shekyl's programs were still held 30 seconds after their services stopped, so nothing more was removed. Run the uninstaller again." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  Delete "$INSTDIR\shekyld.exe"
  Delete "$INSTDIR\shekyl-cli.exe"
  Delete "$INSTDIR\shekyl-wallet-rpc.exe"
  Delete "$INSTDIR\shekyl-rpc-tunnel.exe"
  Delete "$INSTDIR\shekyld.example.toml"
  Delete "$INSTDIR\shekyl.ico"
  RMDir /r "$INSTDIR\tor"
  RMDir /r "$INSTDIR\tor-licenses"
  Delete "$INSTDIR\${SETUP_LOG}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; The shortcuts every account sees, and an earlier installer's in the
  ; elevated account's own Start Menu.
  SetShellVarContext all
  !insertmacro DeleteShortcuts
  SetShellVarContext current
  !insertmacro DeleteShortcuts

  ; Each system PATH entry that is $INSTDIR, with its separator.
  Call un.ReadPath
  ${If} $PathWhy != ""
    DetailPrint "The system PATH was not changed: it could not be read ($PathWhy). Remove $INSTDIR from it by hand."
  ${ElseIf} $PathFound > 0
    Push $PathOut
    Call un.WritePath
    ${If} $PathWhy != ""
      DetailPrint "The system PATH was not changed: it could not be written ($PathWhy). Remove $INSTDIR from it by hand."
    ${Else}
      DetailPrint "$INSTDIR was removed from the system PATH."
    ${EndIf}
  ${EndIf}
  Call un.ClosePath

  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" "shekyld.exe"
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" "shekyl-cli.exe"
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" "shekyl-wallet-rpc.exe"
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" "shekyl-rpc-tunnel.exe"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Shekyl"
  ; Only the installer's own value, then each key only when empty: a
  ; network's rendezvous subkey is its service's, removed above with it
  ; (RT-W14 preflight 3.5).
  DeleteRegValue HKLM "${SHEKYL_KEY}" "InstallDir"
  DeleteRegKey /ifempty HKLM "${RENDEZVOUS_KEY}"
  DeleteRegKey /ifempty HKLM "${SHEKYL_KEY}"
SectionEnd
