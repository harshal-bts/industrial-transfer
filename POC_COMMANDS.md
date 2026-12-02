# Industrial Secure Data Transfer (v1.2) — Step-by-Step POC Execution Guide

> **Architecture Summary:**
> - **Option 1 (Direct SMB 3.1.1 POC):** Requires **2 machines** — **Laptop 1 (Part A Exporter)** + **Laptop 2 (Part C Ingestion Server)**.
> - **Option 2 (Single-USB Air-Gap POC):** Requires **2 or 3 machines** — **Laptop 1 (Part A Exporter)** → **Physical USB** → **Transfer Workstation (Part B)** → **Laptop 2 (Part C Ingestion Server)**.

---

## Default POC Environment & Credentials

| Setting | Default Value |
| :--- | :--- |
| **Laptop 1 (Part A Exporter)** | `192.168.1.123` (or your current Wi-Fi/LAN IP) |
| **Laptop 2 (Part C Server)** | `192.168.1.153` *(configurable dynamically inside the UI — no hardcoding required)* |
| **Operator UI Login** | `operator.name` / `DemoTransfer2026!` |
| **SMB Share Account** | `<LAPTOP2_IP>\ist_transfer` / `SmbPocPass2026!` |
| **Python Executable (Laptop 1)** | `C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe` |

---

## Pre-Flight Checklist (Verify Before Starting POC)

- [ ] Both laptops are on the **same Wi-Fi / LAN subnet** (run `ipconfig` on Laptop 2 to confirm its current IPv4 address).
- [ ] Latest `Industrial-Data-Transfer` codebase is present on **both** Laptop 1 and Laptop 2 (e.g., `C:\Industrial-Data-Transfer` on Laptop 2).
- [ ] `cryptography` package is installed on Laptop 2 (`python -m pip install cryptography`).
- [ ] You have `.ele` (or other industrial dataset) files ready, or generate the sample / 1 GB `.ele` files in Step 1 below.

---

## Step 1: One-Time Provisioning & Sample `.ele` Dataset (Run on Laptop 1)

Open a **standard (non-Admin) PowerShell** inside the `Industrial-Data-Transfer` repository folder on **Laptop 1**:

### 1A. Generate Signed Configs & Keys (Choose SMB-Only OR SMB + Physical USB)

**Option A — Direct SMB POC only (2 machines):**
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "provision_smb_poc.py" --server-host "192.168.1.153" --out-dir ".\poc_bundle"
```

**Option B — Direct SMB + Physical USB Air-Gap POC (replace `E:\` with your plugged-in USB drive letter):**
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "provision_smb_poc.py" --server-host "192.168.1.153" --usb-drive "E:\" --out-dir ".\poc_bundle"
```
This creates:
- `.\poc_bundle\laptop1_part_a_config\` (Part A signed config, sender signing key, provisioning public key, Argon2id `accounts.json`)
- `.\poc_bundle\laptop2_part_c_config\` (Part C signed config, RSA-3072 decryption private key, server Ed25519 receipt signing key)
- `.\poc_bundle\workstation_part_b_config\` *(when `--usb-drive` is used)*

### 1B. Create Sample `.ele` Dataset (Optional — or Use Your Own `.ele` Files via UI)
```powershell
New-Item -ItemType Directory -Force "C:\IST_POC\SourceDataset\Measurements","C:\IST_POC\SourceDataset\Geospatial" | Out-Null
Set-Content "C:\IST_POC\SourceDataset\_DATASET_READY.marker" "READY"
Set-Content "C:\IST_POC\SourceDataset\Measurements\turbine_telemetry.ele" ("ELE_RECORD,ts,rpm,temp`n2026-11-25T10:00:00Z,1800,48.5`n" * 500)
".shp",".shx",".dbf",".prj" | ForEach-Object { Set-Content "C:\IST_POC\SourceDataset\Geospatial\site_boundary$_" "SHAPEFILE-$_-DATA" }
```

### 1C. (Optional) Generate a 1 GB High-Entropy `.ele` File for Large-File & Connection-Drop Testing
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "generate_1gb_demo_ele.py"
```
Creates `C:\IST_POC\LargeDemo\demo_1gb_industrial.ele` (1.0 GiB, ~256 chunks at 4 MiB, backdated 60s so it passes the stability window immediately).

---

## Step 2: Laptop 2 Setup & Start Part C Ingestion Server

### 2A. One-Time Server & SMB 3.1.1 Share Setup (Run in **Administrator PowerShell** on Laptop 2)
```powershell
# 1. Install cryptography library
python -m pip install cryptography

# 2. Create restricted local SMB transfer user
$pw = ConvertTo-SecureString "SmbPocPass2026!" -AsPlainText -Force
New-LocalUser -Name "ist_transfer" -Password $pw -PasswordNeverExpires

# 3. Create isolated server directories
New-Item -ItemType Directory -Force "C:\IST_POC_Server\Incoming","C:\IST_POC_Server\Receipts","C:\IST_POC_Server\Quarantine","C:\IST_POC_Server\CommittedRepository","C:\IST_POC_Server\Journal_PartC" | Out-Null

# 4. Create SMB 3.1.1 encrypted shares
New-SmbShare -Name "IndustrialIncoming" -Path "C:\IST_POC_Server\Incoming" -ChangeAccess "ist_transfer" -EncryptData $true
New-SmbShare -Name "IndustrialReceipts" -Path "C:\IST_POC_Server\Receipts" -ReadAccess "ist_transfer" -EncryptData $true

# 5. Set network profile to Private & enable SMB Firewall rule
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"

# 6. Check Laptop 2's current IPv4 address
ipconfig | Select-String "IPv4"
```
> **Copy Bundle to Laptop 2:** Copy `poc_bundle\laptop2_part_c_config` from Laptop 1 to `C:\IST_POC_Server\config\laptop2_part_c_config` on Laptop 2, and copy the updated `Industrial-Data-Transfer` repo to `C:\Industrial-Data-Transfer`.

### 2B. Start Part C Ingestion Server (Run Every Time on Laptop 2)
```powershell
cd C:\Industrial-Data-Transfer
python industrial_secure_transfer\part_c_server\ingestion_svc.py --config-dir "C:\IST_POC_Server\config\laptop2_part_c_config" --server-signing-key-id "SRV-SIGN-01" --poll-interval 2.0
```
*(Leave this terminal running while performing transfers. It automatically watches `Incoming`, verifies signatures/hashes, decrypts in `Quarantine`, scans, commits to `CommittedRepository`, and writes signed `COMMITTED` receipts to `Receipts`.)*

---

## Step 3: Laptop 1 — Connect SMB Shares & Launch Part A Operator UI

> **IMPORTANT (Windows UAC Token Rule):** Run **`net use`** and launch the **UI** in the **SAME standard (non-Administrator) PowerShell / VS Code terminal**. SMB sessions created in an Administrator PowerShell (`PS C:\WINDOWS\system32>`) are **invisible** to a non-Admin UI process.

Replace `<LAPTOP2_IP>` with Laptop 2's IPv4 address from Step 2A (e.g., `192.168.1.153`):

```powershell
# 1. Verify TCP port 445 is reachable
Test-NetConnection -ComputerName <LAPTOP2_IP> -Port 445

# 2. Authenticate both SMB shares in this non-Admin PowerShell
net use \\<LAPTOP2_IP>\IndustrialIncoming /user:<LAPTOP2_IP>\ist_transfer SmbPocPass2026!
net use \\<LAPTOP2_IP>\IndustrialReceipts /user:<LAPTOP2_IP>\ist_transfer SmbPocPass2026!

# 3. Launch Part A Operator UI
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_a_exporter\runner.py" --config-dir ".\poc_bundle\laptop1_part_a_config"
```

### UI Walkthrough (Option 1 — Direct SMB Transfer)
1. **Sign In (`SCR-01`):** Enter **`operator.name`** / **`DemoTransfer2026!`** and click **`Sign in`**.
2. **Select `.ele` File or Folder (`SCR-02`):**
   - Click **`Browse Files`** (filtered to **`*.ele`** by default) to select one or more `.ele` files (e.g., `demo_1gb_industrial.ele`), **OR** click **`Browse Folder`** to select a folder.
3. **Verify SMB Server IP (`SCR-02`):**
   - Enter Laptop 2's IP in **`SMB Server IP / Host`** (e.g., `192.168.1.153`).
   - Click **`Test SMB`** (or **`[Test Connection]`**). Confirm **`Connection status`** turns green: `Connected • \\<IP>\IndustrialIncoming (SMB 3.1.1, encrypted=True)`.
   - *(Note: `Run preflight` is gated and will not advance until SMB connection succeeds.)*
4. **Run Preflight & Transfer (`SCR-03` → `SCR-04` → `SCR-05` → `SCR-06`):**
   - Click **`Run preflight`** → verify all mandatory gates are green → click **`Start transfer`**.
   - Wait for **`SCR-06 (Option 1 — transfer committed)`** showing verified file count, verified size, and `COMMITTED • CMT-...`.

---

## Step 4: Test Mid-Transfer Wi-Fi Drop & Chunk-Level Delta Resume (1 GB `.ele` Test)

1. Start transferring `C:\IST_POC\LargeDemo\demo_1gb_industrial.ele` via Step 3.
2. Around **25%–40% progress**, either:
   - Click **`Pause`** → wait for **`SCR-15 (Transfer paused)`**, **OR**
   - **Disconnect Wi-Fi** on Laptop 1 → Part A retries automatically (`2s, 5s, 10s`); if still offline, transitions to **`SCR-24 (Connection interrupted — waiting)`** showing exact verified chunk count and bytes.
3. Reconnect Wi-Fi (re-run `net use` if Windows dropped the session) and click **`Retry connection`** (or **`Resume`**).
4. Part A verifies intact chunks on Laptop 2 by SHA-256, **skips all already-uploaded chunks**, and resumes from the exact stopped chunk until **`SCR-06 (COMMITTED)`**.

---

## Step 5: Verify Committed Files, SHA-256 Identity & UI Refresh

### 5A. On Laptop 2 — Verify Committed File & Signed Receipt
```powershell
# List committed files and compute SHA-256 hash of the newest .ele file
$committed = Get-ChildItem -Recurse "C:\IST_POC_Server\CommittedRepository" -Filter "*.ele" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$committed | Select-Object FullName, Length, LastWriteTime
Get-FileHash $committed.FullName -Algorithm SHA256

# Inspect the latest Ed25519-signed COMMITTED receipt
$receipt = Get-ChildItem "C:\IST_POC_Server\Receipts\*.receipt.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content $receipt.FullName
```

### 5B. On Laptop 1 — Compare Source SHA-256 Hash
```powershell
Get-FileHash "C:\IST_POC\LargeDemo\demo_1gb_industrial.ele" -Algorithm SHA256
```
Confirm both **SHA-256 hashes match 100%**.

### 5C. Refresh Receipt Status in Laptop 1 UI
- If Part C committed after Laptop 1 closed or timed out, open **`History` (`SCR-19`)** or **`Transfer details` (`SCR-20`)** in the UI and click **`Refresh`** — Part A verifies `\\<LAPTOP2_IP>\IndustrialReceipts\<transferId>.receipt.json` via Ed25519 and updates the record to **`ACKNOWLEDGED • CMT-...`**.

---

## Step 6: Option 2 — Physical USB Air-Gap Transfer POC

*(Requires provisioning with `--usb-drive "E:\"` in Step 1A; replace `E:\` with your USB drive letter.)*

### 6A. Option 2A — Export Encrypted `.ele` Files to USB (Laptop 1 — Part A)
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_a_exporter\runner.py" --config-dir ".\poc_bundle\laptop1_part_a_config" --usb-root "E:\"
```
1. Sign in → click **`USB • JOB-USB-02`** → pick `.ele` files via **`Browse Files`** → **`Run preflight`** (`SCR-07`, runs 32–64 MiB health probe) → **`Start export`** (`SCR-08`).
2. When **`SCR-09 (EXPORTED_TO_USB)`** appears, click **`Finish`** and safely eject the USB.

### 6B. Option 2B — Forward USB to Server & 7-Gate Cleanup (Transfer Workstation — Part B)
Plug the USB into the network-connected workstation (with `net use` active to Laptop 2) and run:
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_b_workstation\runner.py" --config-dir ".\poc_bundle\workstation_part_b_config" --usb-root "E:\"
```
1. Sign in → verify **`SCR-10`** read-only USB + SMB preflight → click **`Start import`** (`SCR-11`, streams directly USB → SMB with zero local staging).
2. When Part C commits and writes the signed receipt to `E:\Receipts\`, **`SCR-12`** appears → click **`Review USB cleanup`** (`SCR-13`) → **`Confirm cleanup`** (`SCR-26`).

### 6C. Return USB to Laptop 1 & Acknowledge Receipt (Part A)
Plug the same USB back into Laptop 1, launch Part A with `--usb-root "E:\"`, and click **`USB Receipt`** on `SCR-02` to verify the signed receipt (`SCR-14`) and unlock the next strict-mode USB export.

---

## Step 7: Automated Verification & Troubleshooting

### Run Automated Verification Suites (Single-Machine)
```powershell
# 1. Run all 12 unit, security, crypto, AST isolation & UI test suites
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\tests\test_suite.py"

# 2. Run 7-stage end-to-end pipeline validation (.ele + CSV + JPG + Shapefile)
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "validate_demo.py"

# 3. Launch single-machine live UI preview (runs real Part A + Part C locally)
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "launch_ui_preview.py"
```

### Diagnose Incoming Uploads & Server Journal on Laptop 2
```powershell
# Check chunks and manifest.signed.json arrival in Incoming
Get-ChildItem "C:\IST_POC_Server\Incoming" -Directory | ForEach-Object { $f = Get-ChildItem $_.FullName -Recurse -File; [PSCustomObject]@{ Transfer=$_.Name; Chunks=($f | Where-Object Name -like "CHK-*").Count; HasManifest=[bool]($f | Where-Object Name -eq "manifest.signed.json") } }

# Check the last 3 Part C journal records
Get-ChildItem "C:\IST_POC_Server\Journal_PartC\SEG-*.json" | Sort-Object Name -Descending | Select-Object -First 3 | ForEach-Object { Get-Content $_.FullName }
```

### Clean Lab Reset on Laptop 2 (Archives Previous Runs Without Deleting)
```powershell
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
New-Item -ItemType Directory -Force "C:\IST_POC_Server\_archive_$ts" | Out-Null
Move-Item "C:\IST_POC_Server\Journal_PartC","C:\IST_POC_Server\Quarantine","C:\IST_POC_Server\Incoming\*" "C:\IST_POC_Server\_archive_$ts" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "C:\IST_POC_Server\Journal_PartC","C:\IST_POC_Server\Quarantine" | Out-Null
```
