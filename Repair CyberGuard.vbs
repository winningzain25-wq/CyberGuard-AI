
Option Explicit
Dim shell, files, root, python, entry
Set shell = CreateObject("WScript.Shell")
Set files = CreateObject("Scripting.FileSystemObject")
root = files.GetParentFolderName(WScript.ScriptFullName)
python = files.BuildPath(root, ".venv\Scripts\pythonw.exe")
entry = files.BuildPath(root, "CyberGuard Desktop.pyw")
If Not files.FileExists(python) Or Not files.FileExists(entry) Then
    MsgBox "Restore the CyberGuard project and its virtual environment before repairing the shortcut.", vbCritical, "CyberGuard AI"
    WScript.Quit 1
End If
shell.Run """" & python & """ """ & entry & """ repair", 0, False
