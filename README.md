# SalusCare MiniMFA

A tiny standalone TOTP authenticator (MFA code generator) for Windows. One small `.exe`, nothing to install.

## Download

Grab `MiniMFA.exe` from the [latest release](../../releases/latest) and run it. Requires Windows with .NET Framework 4.x (built into Windows 10/11).

> Windows SmartScreen may warn that the app is unrecognized because it is not code-signed. Choose **More info → Run anyway**.

## Usage

- **Add...** – enter an account name and the setup key from the website (usually under "can't scan the QR code?"). Spaces are fine. You can also paste a full `otpauth://totp/...` URI.
- The list shows each account's current code and seconds remaining (red in the last 5 seconds).
- **Double-click** an account (or select it and press **Ctrl+C**) to copy its code.
- **Remove** / **Delete** key removes an account for all users (with confirmation).
- Advanced options: 6/7/8 digits, 30/60 second period, SHA1/SHA256/SHA512.

## Where secrets are stored

`%ProgramData%\MiniMFA\accounts.dat`, shared by **all users of the PC**. Anyone who can sign in to that PC can see, copy, add and remove the accounts, so only use it where everyone is meant to have these codes.

The file is encrypted with Windows DPAPI (machine scope), so it cannot be moved to another PC. Keep the website's backup/recovery codes somewhere safe.

**Upgrading from v1.0.0:** that version kept accounts private to each Windows user. On first start, the app asks whether to share them with everyone. If you choose Yes, the old private file is kept as a backup in `%APPDATA%\MiniMFA`.

## Build from source

No SDK needed — uses the C# compiler that ships with Windows:

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /out:MiniMFA.exe /r:System.Security.dll MiniMFA.cs
```

Self-test of the codes (RFC 6238 test vectors) and shared storage (build as a console app to see output):

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /out:MiniMFA-test.exe /r:System.Security.dll MiniMFA.cs
.\MiniMFA-test.exe --selftest
```
