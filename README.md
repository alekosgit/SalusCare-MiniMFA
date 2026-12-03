# SalusCare MiniMFA

A tiny standalone TOTP authenticator (MFA code generator) for Windows. One small `.exe`, nothing to install.

## Download

Grab `MiniMFA.exe` from the [latest release](../../releases/latest) and run it. Requires Windows with .NET Framework 4.x (built into Windows 10/11).

> Windows SmartScreen may warn that the app is unrecognized because it is not code-signed. Choose **More info → Run anyway**.

## Usage

- **Add...** – enter an account name and the setup key from the website (usually under "can't scan the QR code?"). Spaces are fine. You can also paste a full `otpauth://totp/...` URI.
- The list shows each account's current code and seconds remaining (red in the last 5 seconds).
- **Double-click** an account (or select it and press **Ctrl+C**) to copy its code.
- **Remove** / **Delete** key removes an account (with confirmation).
- Advanced options: 6/7/8 digits, 30/60 second period, SHA1/SHA256/SHA512.

## Where secrets are stored

`%APPDATA%\MiniMFA\accounts.dat`, encrypted with Windows DPAPI (current user scope). Only your Windows account on that PC can decrypt it, so the file cannot be moved to another PC or user. Keep the website's backup/recovery codes somewhere safe.

## Build from source

No SDK needed — uses the C# compiler that ships with Windows:

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /out:MiniMFA.exe /r:System.Security.dll MiniMFA.cs
```

Self-test against the RFC 6238 test vectors (build as a console app to see output):

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /out:MiniMFA-test.exe /r:System.Security.dll MiniMFA.cs
.\MiniMFA-test.exe --selftest
```
