# PAM Native Launcher

Windows native launcher cho RDP theo flow browser -> custom protocol -> launcher -> mstsc -> PAM tunnel -> target.

## Flow

1. User bam `Native` trong PAM UI
2. Browser mo `pamnative://launch?payload=...`
3. Windows protocol handler goi `PamNativeLauncher.exe`
4. Launcher goi backend lay payload mot lan
5. Launcher mo local loopback listener tren `127.0.0.1:<ephemeral-port>`
6. Launcher rewrite `.rdp` tam ve loopback local
7. Launcher inject credential tam vao Windows Credential Manager bang `cmdkey`
8. Launcher goi `mstsc.exe`
9. Khi `mstsc` ket noi, launcher relay luong RDP qua WebSocket tunnel ve PAM
10. Khi `mstsc` thoat, launcher xoa credential va file tam

## Publish

```bash
powershell -ExecutionPolicy Bypass -File launcher/publish-launcher.ps1
```

## Dang ky protocol handler

```bash
powershell -ExecutionPolicy Bypass -File launcher/install-protocol.ps1
```

Sau buoc nay, browser co the goi thang `pamnative://...`.

## Manual run

```bash
PamNativeLauncher.exe "http://localhost:4000/api/native-launch/<token>"
PamNativeLauncher.exe "pamnative://launch?payload=http%3A%2F%2Flocalhost%3A4000%2Fapi%2Fnative-launch%2F<token>"
```

## Luu y

- Credential khong duoc embed vao file `.rdp`
- `launchUrl` la token mot lan, TTL ngan
- Cleanup credential dung `cmdkey /delete`
- Protocol duoc dang ky o `HKCU\Software\Classes\pamnative`
- `mstsc` khong ket noi truc tiep toi target; no chi ket noi vao loopback local, con PAM server la hop trung gian toi target that
