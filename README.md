# PAM Console

Phien ban hien tai da duoc nang cap tu launcher demo thanh control plane PAM theo huong Delinea-like:

- RBAC voi `User`, `Role`, `Permission`, `Resource scope`
- Least privilege policy theo target
- Separation of duties cho approval
- JIT access request va approval workflow
- Shadow account tracking cho session
- LDAP / MFA connector posture
- SSH / RDP launcher, session recording, clipboard, SFTP
- Native `.rdp` file download cho target RDP
- Windows native launcher cho `mstsc` + inject credential tam thoi + RDP tunnel qua PAM

## Kien truc hien tai

### Control plane

- Web UI / API
- RBAC va permission catalog
- Access policy engine
- Access request + approval queue
- Audit log va governance dashboard

### Session plane

- SSH launcher + terminal web
- RDP launcher qua gateway URL
- Native RDP download `.rdp`
- Native Windows launcher su dung `cmdkey + mstsc`
- Native RDP tunnel theo flow A -> B(PAM) -> C(target)
- Session recording cho SSH
- Shadow identity mapping va teardown
- SFTP upload qua SSH

## Data model chinh

SQLite hien tai co cac bang:

- `users`
- `roles`
- `permissions`
- `role_permissions`
- `resource_scopes`
- `secrets`
- `secret_role_permissions`
- `targets`
- `access_policies`
- `access_requests`
- `sessions`
- `shadow_accounts`
- `identity_sources`
- `mfa_providers`
- `audit_logs`

## Tinh nang governance moi

- Chinh sach tren tung target:
  - `require_mfa`
  - `require_approval`
  - `just_in_time`
  - `duration_minutes`
  - `shadow_mode`
  - `command_filter_profile`
  - `network_zone`
- Approval queue va SoD:
  - requester khong duoc tu approve request cua minh
- Shadow user:
  - session tao `shadow_username`
  - session dong thi danh dau shadow account da retire
- Connector posture:
  - LDAP source
  - privacyIDEA MFA provider

## Chay local

1. Tao file `.env` tu `.env.example`
2. Dat `PAM_MASTER_KEY` va `JWT_SECRET`
3. Neu dung RDP gateway, dat `GUACAMOLE_BASE_URL` hoac cau hinh gateway URL tren tung target
4. Cai package:

```bash
npm install
```

5. Chay dev:

```bash
npm run dev
```

6. Build production:

```bash
npm run build
npm start
```

## Native MSTSC Launcher

Build launcher:

```bash
powershell -ExecutionPolicy Bypass -File launcher/publish-launcher.ps1
```

Dang ky protocol handler:

```bash
powershell -ExecutionPolicy Bypass -File launcher/install-protocol.ps1
```

Su dung:

1. Trong UI, vao `Connections`
2. Chon target RDP
3. Bam `Native`
4. Browser se goi `pamnative://...`
5. Windows launcher tu mo `mstsc`

Launcher se:

- lay payload launch mot lan
- mo local loopback listener tren may user
- rewrite `.rdp` tam ve `127.0.0.1:<ephemeral-port>`
- inject credential tam vao Windows Credential Manager cho loopback target
- mo `mstsc.exe`
- relay toan bo luong RDP qua PAM server roi moi vao target that
- cleanup credential khi `mstsc` thoat

## Tai khoan seed

- `admin / Admin@12345`
- `devops / DevOps@12345`

## Luu y ky thuat

- MFA hien tai duoc model hoa trong policy va connector posture, chua thuc hien challenge that voi privacyIDEA.
- LDAP hien tai duoc model hoa va seed posture, chua thuc hien dong bo that.
- SSH command filtering hien tai duoc the hien qua `command_filter_profile`; enforcement thuc te nen dat o SSH proxy / jump host.
- RDP recording va metadata nen dat o gateway/proxy, khong nen tu render native trong web app.
- `.rdp` file hien tai khong embed password. Day la gioi han ky thuat dung va an toan: muon giong Delinea/CyberArk theo nghia native launcher khong lo credential, can them local launcher / broker de inject credential vao MSTSC thay vi ghi password vao file.
- Native launcher hien tai la buoc dau tien cua broker local. Credential van di tu backend xuong launcher qua `launchUrl` one-time token, sau do chi ton tai tam thoi trong memory va Windows Credential Manager trong thoi gian session.
- De dat trai nghiem "bam la vao duoc" dung nhu Delinea/CyberArk, bat buoc phai publish launcher va dang ky `pamnative://` protocol handler tren Windows.
