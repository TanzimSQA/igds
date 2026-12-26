# Cross-Linux & Kali Integration

IGDS is a **cross-Linux distribution** platform supporting:
1. Kali Linux
2. Parrot Security OS
3. Ubuntu
4. Debian
5. Linux Mint
6. Fedora
7. Arch Linux
8. BlackArch
9. openSUSE
10. Windows 11 (local built-in adapters + WSL2 + authorized SSH)

## Detection Mechanism
- Reads `/etc/os-release` (`ID`, `ID_LIKE`, `PRETTY_NAME`, `VERSION_ID`).
- Detects available package managers (`apt`, `dpkg`, `dnf`, `yum`, `pacman`, `zypper`, `flatpak`).
- On Windows 11, runs `wsl.exe -l -v` to discover **any** installed WSL2 distribution (never assuming the name is `kali-linux`).
- Optionally connects to an authorized remote Linux machine over SSH using key-based `BatchMode=yes`.

## Safe Execution
All commands are executed as argument arrays (`shell=False`) with timeouts, separate stdout/stderr capture, exit code recording, and emergency cancellation.
