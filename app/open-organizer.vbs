' Mizo Laptop Organizer - hidden opener v3.1.2
' Why this file exists: wscript.exe is a GUI program, so Windows never creates
' a console window for it. Run(..., 0, False) then starts PowerShell with a
' hidden window (SW_HIDE) at creation time. That works even when Windows
' Terminal is the default console on Windows 11, where "powershell
' -WindowStyle Hidden" is ignored and a black window stays on screen.
' Do NOT use conhost --headless here: it is undocumented and drops exit codes.
' Modes:
'   open-organizer.vbs [-AutoScan]            -> opens the program (launcher.ps1)
'   open-organizer.vbs -RunScript <file> ...  -> runs another .ps1 hidden
Option Explicit
Dim shell, fso, appDir, psExe, scriptPath, cmd, i, firstArg, msgFail
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
appDir = fso.GetParentFolderName(WScript.ScriptFullName)
psExe = shell.ExpandEnvironmentStrings("%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe")
If Not fso.FileExists(psExe) Then psExe = "powershell.exe"
msgFail = ChrW(1575) & ChrW(1604) & ChrW(1576) & ChrW(1585) & ChrW(1606) & ChrW(1575) & ChrW(1605) & ChrW(1580) & ChrW(32) & ChrW(1605) & ChrW(1575) & ChrW(32) & ChrW(1601) & ChrW(1578) & ChrW(1581) & ChrW(1588) & ChrW(46) & ChrW(32) & ChrW(1603) & ChrW(1604) & ChrW(1605) & ChrW(32) & ChrW(1605) & ChrW(1610) & ChrW(1586) & ChrW(1608) & ChrW(32) & ChrW(1608) & ChrW(1575) & ChrW(1576) & ChrW(1593) & ChrW(1578) & ChrW(32) & ChrW(1604) & ChrW(1607) & ChrW(32) & ChrW(1589) & ChrW(1608) & ChrW(1585) & ChrW(1577) & ChrW(32) & ChrW(1575) & ChrW(1604) & ChrW(1585) & ChrW(1587) & ChrW(1575) & ChrW(1604) & ChrW(1577) & ChrW(32) & ChrW(1583) & ChrW(1610) & ChrW(46)
Function Q(ByVal s)
    Q = Chr(34) & Replace(s, Chr(34), Chr(34) & Chr(34)) & Chr(34)
End Function
firstArg = 0
scriptPath = appDir & "\launcher.ps1"
If WScript.Arguments.Count >= 2 Then
    If LCase(WScript.Arguments(0)) = "-runscript" Then
        scriptPath = WScript.Arguments(1)
        firstArg = 2
    End If
End If
If Not fso.FileExists(scriptPath) Then
    MsgBox msgFail & vbCrLf & scriptPath, vbCritical, "Mizo - Laptop Organizer"
    WScript.Quit 1
End If
cmd = Q(psExe) & " -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File " & Q(scriptPath)
If firstArg = 0 Then cmd = cmd & " -HiddenLaunch"
For i = firstArg To WScript.Arguments.Count - 1
    cmd = cmd & " " & Q(WScript.Arguments(i))
Next
On Error Resume Next
shell.CurrentDirectory = appDir
Err.Clear
shell.Run cmd, 0, False
If Err.Number <> 0 Then
    MsgBox msgFail & vbCrLf & Err.Description, vbCritical, "Mizo - Laptop Organizer"
    WScript.Quit 1
End If
WScript.Quit 0
