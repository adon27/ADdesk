# The ADdesk Windows service

Phase 7: ADdesk keeps working with nobody at the PC, including the login screen, the lock screen and UAC prompts. Design and decisions: [phase-7-tasks.md](phase-7-tasks.md).

## How it works

- **`addesk-service.exe`** runs as a Windows service (LocalSystem, automatic start, restarted if it fails). It keeps one helper running in the session shown on the screen.
- **The helper** is `addesk-desktop.exe host --service`, running as SYSTEM in that session. As SYSTEM it can move to whichever desktop has input: the user's, the login or lock screen, or a UAC prompt. It captures that desktop and sends input to it.
- **When the session changes** (a log-in, log-out or user switch), the service moves the helper to the new one. If the helper stops, the service starts a new one: after 1 s, waiting longer each time it stops quickly, up to 30 s.
- **Its own ID and a permanent password.** The service has its own ADdesk ID, apart from the app's. Access is by the password set at install, with no question to anyone at the PC.
- **Ctrl+Alt+Del:** the session toolbar has a Ctrl+Alt+Del button. The helper passes the request to the service, which presses it. Windows accepts that only from a service, and only with the policy `SoftwareSASGeneration` = 1, which the installer sets.
- **Files:** `%ProgramData%\ADdesk\service`, readable by SYSTEM and Administrators only.
  - `device.key`: the service's identity.
  - `password.bin`: the password, also sealed with DPAPI.
  - `service.log`: the log. The password is never written to it.

## Install (as administrator)

Build the release binaries (`cargo build --release -p addesk-service -p addesk-desktop`). The two programs must sit together in a folder that only administrators can change, for example:

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\ADdesk"
```
```powershell
Copy-Item target\release\addesk-service.exe, target\release\addesk-desktop.exe "C:\Program Files\ADdesk\"
```
```powershell
& "C:\Program Files\ADdesk\addesk-service.exe" install
```

It asks for the permanent password (at least 10 characters), then starts the service. Its ID:

```powershell
& "C:\Program Files\ADdesk\addesk-service.exe" status
```

## Commands

| Command | What it does |
|---|---|
| `install` | Locks down the data folder, asks for the password, sets the Ctrl+Alt+Del policy (remembering the old value), registers the service and starts it. |
| `status` | The service's state and its ADdesk ID. |
| `set-password` | A new permanent password; restarts the service. |
| `uninstall` | Stops and removes the service, puts the Ctrl+Alt+Del policy back, and deletes the password. The device key stays, so installing again gives the same ID. |
| `console [--data-dir DIR]` | The same supervision without installing, as the current user, for tests. The password comes from `ADDESK_SERVICE_PASSWORD`. As a normal user the helper cannot reach the login screen or UAC prompts, and Ctrl+Alt+Del is only logged. |

## Checks

**Done on this PC without installing (console mode, through the live server, 2026-11-23):**
- The helper started under the supervisor and came online with its own ID.
- A viewer with another identity got the picture using the permanent password.
- Ctrl+Alt+Del from the viewer reached the supervisor with the right token. It was logged rather than sent, as in console mode.
- Killing the helper: the supervisor started a new one within a second, with the same ID.
- Time to the first picture: the same as the ordinary host, measured back to back.

**For the owner, once installed** (these change the PC's configuration, so they are not run automatically):
1. `status` shows the service running and its ID.
2. Connect to that ID with the permanent password. From this PC this works with a second identity; from WSL it works with the Linux viewer.
3. **Lock screen:** lock the PC (Win+L). From the viewer, the lock screen shows, and typing the PIN or password logs in.
4. **UAC:** start something that asks for administrator rights. The prompt shows in the viewer and can be answered from it.
5. **Ctrl+Alt+Del:** the button in the session toolbar brings up the Ctrl+Alt+Del screen.
6. **Reboot:** after a restart, with nobody logged in, the same ID is online and the login screen shows.
7. `uninstall` removes it all.
