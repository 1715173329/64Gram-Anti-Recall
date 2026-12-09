# 64Gram Anti-Recall

64Gram Anti-Recall is a Rust plugin for the official 64Gram v1.2.15 Windows
x64 portable build. It keeps eligible incoming messages that 64Gram
has already loaded and shows `deleted` next to their timestamps after
deletion or expiration.
[Official 64Gram v1.2.15 release](https://github.com/TDesktop-x64/tdesktop/releases/tag/v1.2.15)

## Run the plugin

1. Place `Anti-Revoke-Launcher.exe` and `anti_revoke.dll` next to `64Gram.exe`.
2. Exit 64Gram completely, including its system tray instance.
3. Open `Anti-Revoke-Launcher.exe`.

The launcher checks the SHA-256 of `64Gram.exe` and loads the plugin before
the client starts. If the build is unsupported or the plugin fails to load,
the launcher reports the issue and tries to start 64Gram directly.

The supported `64Gram.exe` has the following SHA-256.

```text
4b89e7aa26646192291564c563a644ff8556d1a50916056f455f0bea0b6f555d
```

## Message retention

Retained messages are available during the current session. The plugin
handles deletion updates for ordinary chats and channels, chat auto-delete
for loaded text and supported media, and expiration of timed and view-once
media. Supported media includes photos, videos, voice messages, and files.
Opening or playing the original depends on whether 64Gram has the media
data or can still fetch it.

When the server deletes an ephemeral version attached to an existing message,
the plugin keeps that version in the same bubble for the current session.
A later edit or a new ephemeral version can replace it and clear the
`deleted` status. Incoming standalone ephemeral messages are retained when
the server deletes them or the client's periodic cleanup expires them.

Deletion updates identify the message IDs without identifying who deleted
them, so administrator deletions and deletions from another device may also
produce the `deleted` status. Deleting a message directly in the local chat
window follows 64Gram's local deletion path.

## Cross-compile on Linux

Install Rust and the MinGW-w64 cross-compiler
(`x86_64-w64-mingw32-gcc`), then run these commands from the project root.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --locked --release --target x86_64-pc-windows-gnu
```

Both artifacts are written to `target/x86_64-pc-windows-gnu/release/`.

## Generate compatibility profiles

The profile generator requires Python 3, `x86_64-w64-mingw32-objdump`, the
official v1.2.15 Windows x64 portable executable, and the official x64
executables you want to check.

It uses the v1.2.15 executable as a reference. It allows call targets and
global data references to move while checking instruction patterns, field
offsets, and key call relationships. It works without PDB files.

```sh
python3 tools/generate_profiles.py \
    /path/to/v1.2.15/64Gram.exe \
    /path/to/new/64Gram.exe > profiles.rs.tmp &&
    mv profiles.rs.tmp src/profiles_generated.rs &&
    cargo build --locked --release --target x86_64-pc-windows-gnu
```

Pass multiple candidate executables to generate a table containing the
reference and all matching candidates. If a candidate fails verification,
the command reports that failure and preserves the existing profile table.
The bundled table currently contains v1.2.15.

## Credits

[SpriteOvO/Telegram-Anti-Revoke](https://github.com/SpriteOvO/Telegram-Anti-Revoke)
