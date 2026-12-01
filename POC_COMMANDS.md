# 2-Laptop SMB 3.1.1 POC — Quick Command Reference

- **Laptop 1 (Sender / Part A Exporter):** `192.168.1.123`
- **Laptop 2 (Server / Part C Ingestion):** `192.168.1.153`
- **Operator UI Login:** `operator.name` / `DemoTransfer2026!`
- **SMB Share Credentials:** `192.168.1.153\ist_transfer` / `SmbPocPass2026!`

---

## Laptop 2 (`192.168.1.153` — Ingestion Server)

### 1. One-Time Setup (Run in Administrator PowerShell)
```powershell
# Install cryptography if not already installed
python -m pip install cryptography

# Create local SMB user
$pw = ConvertTo-SecureString "SmbPocPass2026!" -AsPlainText -Force
New-LocalUser -Name "ist_transfer" -Password $pw -PasswordNeverExpires

# Create server directories
New-Item -ItemType Directory -Force "C:\IST_POC_Server\Incoming","C:\IST_POC_Server\Receipts","C:\IST_POC_Server\Quarantine","C:\IST_POC_Server\CommittedRepository","C:\IST_POC_Server\Journal_PartC" | Out-Null

# Create SMB 3.1.1 encrypted shares & enable firewall
New-SmbShare -Name "IndustrialIncoming" -Path "C:\IST_POC_Server\Incoming" -ChangeAccess "ist_transfer" -EncryptData $true
New-SmbShare -Name "IndustrialReceipts" -Path "C:\IST_POC_Server\Receipts" -ReadAccess "ist_transfer" -EncryptData $true
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"
```
*(Copy `poc_bundle\laptop2_part_c_config` from Laptop 1 to `C:\IST_POC_Server\config\laptop2_part_c_config` on Laptop 2, and copy the repo to `C:\Industrial-Data-Transfer`.)*

### 2. Start Part C Ingestion Server (Run Every Time)
```powershell
cd C:\Industrial-Data-Transfer
python industrial_secure_transfer\part_c_server\ingestion_svc.py --config-dir "C:\IST_POC_Server\config\laptop2_part_c_config" --server-signing-key-id "SRV-SIGN-01" --poll-interval 2.0
```

### 3. Verify Received Files & Signed Receipts on Laptop 2
```powershell
Get-ChildItem -Recurse "C:\IST_POC_Server\CommittedRepository"
Get-ChildItem "C:\IST_POC_Server\Receipts"
```

### 4. (Optional) Archive Old Lab Runs for a Clean Reset on Laptop 2
```powershell
$ts = Get-Date -Format "yyyyMMdd_HHmmss"; New-Item -ItemType Directory -Force "C:\IST_POC_Server\_archive_$ts" | Out-Null; Move-Item "C:\IST_POC_Server\Journal_PartC","C:\IST_POC_Server\Quarantine","C:\IST_POC_Server\Incoming\*" "C:\IST_POC_Server\_archive_$ts" -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "C:\IST_POC_Server\Journal_PartC","C:\IST_POC_Server\Quarantine" | Out-Null
```

---

## Laptop 1 (`192.168.1.123` — Industrial PC / Part A Exporter)

### 1. One-Time Provisioning & Sample Dataset (Run inside Repo Folder)
```powershell
# Generate signed configs & keys for both laptops
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "provision_smb_poc.py" --server-host "192.168.1.153" --out-dir ".\poc_bundle"

# Create sample default dataset with .ele files (optional; you can also choose any .ele files or folders via Browse Folder / Browse Files in the UI)
New-Item -ItemType Directory -Force "C:\IST_POC\SourceDataset\Measurements","C:\IST_POC\SourceDataset\Geospatial" | Out-Null
Set-Content "C:\IST_POC\SourceDataset\_DATASET_READY.marker" "READY"
Set-Content "C:\IST_POC\SourceDataset\Measurements\turbine_telemetry.ele" ("ELE_RECORD,ts,rpm,temp`n2026-11-25T10:00:00Z,1800,48.5`n" * 500)
Set-Content "C:\IST_POC\SourceDataset\Measurements\turbine_run.csv" ("ts,rpm,temp`n2026-11-25T10:00:00Z,1800,48.5`n" * 500)
".shp",".shx",".dbf",".prj" | ForEach-Object { Set-Content "C:\IST_POC\SourceDataset\Geospatial\site_boundary$_" "SHAPEFILE-$_-DATA" }
```

### 2. Connect SMB Shares (Run in Same Non-Elevated PowerShell Before Launching UI)
```powershell
Test-NetConnection -ComputerName 192.168.1.153 -Port 445
net use \\192.168.1.153\IndustrialIncoming /user:192.168.1.153\ist_transfer SmbPocPass2026!
net use \\192.168.1.153\IndustrialReceipts /user:192.168.1.153\ist_transfer SmbPocPass2026!
```

### 3. Launch Part A Exporter UI (Run Every Time)
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_a_exporter\runner.py" --config-dir ".\poc_bundle\laptop1_part_a_config"
```
1. Sign in with **`operator.name`** / **`DemoTransfer2026!`**.
2. Click **`Browse Files`** (or **`Browse Folder`**) to select any dataset/images from File Explorer, or keep the default `C:\IST_POC\SourceDataset`.
3. Click **`Run preflight`** → **`Start transfer`**.

---

## Option 2 — Physical USB Air-Gap Transfer (Part A → USB → Part B → Part C)

*(Replace `E:\` with your plugged-in USB flash drive letter.)*

### 1. Provision Signed Configs Including Physical USB Hardware Binding
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "provision_smb_poc.py" --server-host "192.168.1.153" --usb-drive "E:\" --out-dir ".\poc_bundle"
```
This auto-detects the USB's physical hardware serial number, Windows Volume GUID, and filesystem, registers it in `authorized_usb_devices`, adds **`JOB-USB-02`** to `laptop1_part_a_config`, and creates **`workstation_part_b_config`**. *(Re-copy `laptop2_part_c_config` to Laptop 2 if you re-provisioned new keys.)*

### 2. Option 2A — Export Encrypted `.ele` / Dataset Files to USB (Laptop 1 — Part A)
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_a_exporter\runner.py" --config-dir ".\poc_bundle\laptop1_part_a_config" --usb-root "E:\"
```
1. Sign in (`operator.name` / `DemoTransfer2026!`).
2. Click **`USB • JOB-USB-02`**, optionally pick `.ele` files via **`Browse Files`**, then click **`Run preflight`** → **`Start export`**.
3. Safely eject the USB when **`SCR-09 (EXPORTED_TO_USB)`** appears.

### 3. Option 2B — Forward USB to Server & Run 7-Gate Cleanup (Transfer Workstation — Part B)
```powershell
& "C:\Users\LENOVO\AppData\Local\Programs\Python\Python314\python.exe" "industrial_secure_transfer\part_b_workstation\runner.py" --config-dir ".\poc_bundle\workstation_part_b_config" --usb-root "E:\"
```
1. Sign in (`operator.name` / `DemoTransfer2026!`) → review **`SCR-10`** read-only USB + SMB preflight → click **`Start import`**.
2. Once Part C commits and writes the signed receipt to `E:\Receipts\`, **`SCR-12`** appears → click **`Review USB cleanup`** (`SCR-13`) → **`Confirm cleanup`** (`SCR-26`).

### 4. Return USB to Laptop 1 & Acknowledge Receipt (Part A)
Plug the same USB back into Laptop 1, launch Part A with `--usb-root "E:\"`, and click **`USB Receipt`** on `SCR-02` to verify the signed receipt (`SCR-14`) and unlock the next strict-mode USB export.
