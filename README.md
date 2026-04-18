# SecureVault

SecureVault is an offline desktop vault for files and folders, built with C++20 and Qt6.

The application is designed for local-first usage: vault creation, unlock, import, browsing, and restore happen on-device with no cloud dependency.

## Features

- Encrypted `.vault` container format
- Password-based unlock with Argon2id key derivation
- Recovery flow using security question + answer
- File and folder import with preserved folder hierarchy
- Explorer-style tree view with multi-select operations
- Extract, restore-to-original-path, remove-from-vault
- Auto-lock on inactivity
- Drag-and-drop import

## Security Model

- Encryption primitives: libsodium
- Stream/AEAD protection for vault content and integrity
- Master secret is wrapped by password/recovery-derived keys
- Password and recovery answers are not stored in plaintext
- Sensitive buffers are cleared where practical in application code

## Tech Stack

- C++20
- Qt6 Widgets
- CMake
- libsodium

## Repository Layout

- `src/` application source files
- `include/` headers
- `resources/` Qt resources (icons)
- `CMakeLists.txt` build configuration
- `build_securevault.bat` Windows helper build script

## Build Requirements (Windows)

- Visual Studio 2022 Build Tools (MSVC v143, Windows SDK)
- CMake 3.20+
- Qt6 MSVC 64-bit kit
- libsodium (vcpkg recommended)

## Build

From the repository root:

```powershell
$cm = "C:\Program Files\CMake\bin\cmake.exe"
$qt = "C:\Qt\6.8.3\msvc2022_64\lib\cmake\Qt6"

& $cm -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release -DQt6_DIR="$qt"
& $cm --build build-release
```

Binary output:

- `build-release/SecureVault.exe`

Alternative helper:

```bat
build_securevault.bat C:\Qt\6.8.3\msvc2022_64\lib\cmake\Qt6
```

## Run

```powershell
.\build-release\SecureVault.exe
```

## Packaging (Portable)

The project uses `windeployqt` + runtime dependency copy during local packaging.
Example packaged output in this workspace:

- `dist/SecureVault/`
- `dist/SecureVault-portable.zip`

## Current Status

The project is actively iterated for:

- UI/UX polish
- Large-file and large-folder performance
- Additional hardening and edge-case handling

## License

No license file is currently included.
If this repository is going public, add a `LICENSE` file before publishing.
