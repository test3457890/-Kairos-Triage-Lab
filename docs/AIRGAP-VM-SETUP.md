# Air-Gapped Kali VM Setup Guide — Kairos Triage Lab

This guide describes how to build a repeatable, offline-first Kali Linux triage VM for **Kairos Triage Lab** with strict network isolation, optional **INetSim** simulation, a **Golden Snapshot** workflow, and **read-only** sample transfer from Windows (`PC-Security-Toolkit`).

---

## 1. Golden Snapshot Workflow (Online Staging -> Air-Gap Sever)

Perform all software installation **before** introducing any untrusted samples:

1. **Create a clean Kali Linux VM** (VirtualBox, VMware Workstation, or KVM/QEMU) with at least 4 vCPUs, 8 GB RAM (16 GB if running larger local Ollama models), and 60 GB disk.
2. **Temporarily attach a NAT adapter** solely for initial package installation.
3. **Install system and static triage packages:**
   ```bash
   sudo apt update && sudo apt upgrade -y
   sudo apt install -y python3-venv python3-pip file ssdeep yara inetsim
   ```
4. **Clone Kairos Triage Lab and install Python dependencies into a virtualenv:**
   ```bash
   git clone https://github.com/test3457890/-Kairos-Triage-Lab.git ~/Kairos-Triage-Lab
   cd ~/Kairos-Triage-Lab
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```
5. **(Optional) Install Mandiant FLARE `capa` (standalone binary + rules):**
   Download the official Linux release of `capa` from Mandiant's GitHub releases, place `capa` in `/usr/local/bin/capa`, and verify `capa --version` works offline.
6. **(Optional) Install local Ollama and pre-pull your offline model:**
   ```bash
   # Install Ollama while online, then pull a compact local model:
   ollama pull llama3.2
   # Ensure Ollama binds strictly to loopback (default 127.0.0.1:11434):
   sudo systemctl enable --now ollama
   ```
7. **Verify Kairos Triage Lab starts and passes unit tests offline:**
   ```bash
   cd ~/Kairos-Triage-Lab
   .venv/bin/pytest -v
   ```
8. **Sever internet access permanently** (see Section 2 below).
9. **Shut down cleanly and take your Golden Snapshot:**
   - Name it `GOLDEN-CLEAN-AIRGAPPED`.
   - **Rule:** After every triage session involving untrusted artifacts, export only your JSON/Markdown case reports (never the raw sample) and **revert the VM to `GOLDEN-CLEAN-AIRGAPPED`**.

---

## 2. VM Network Isolation

Never leave a NAT or Bridged adapter attached during malware triage.

### Hypervisor Settings
- **Network Adapter:** Set to **Host-Only** (or **Internal Network** if running a dedicated INetSim VM).
- **Disable Shared Clipboard** (set to `Disabled` — prevents accidental copy/paste or clipboard monitoring across host/guest).
- **Disable Drag-and-Drop** (set to `Disabled`).
- **Disable USB auto-attach** and audio/printer passthrough.

### Verify Zero Internet Egress Inside Kali
Assign a static IP on the isolated lab subnet (e.g., `192.168.56.10/24`) with **no default route** to the host's internet connection:

```bash
# Confirm no default gateway exists (unless pointing to an isolated INetSim VM)
ip route show

# Confirm external DNS and internet egress fail
ping -c 2 1.1.1.1       # Expected: Network is unreachable
curl -m 3 https://example.com  # Expected: Failed to connect
```

---

## 3. Optional INetSim Setup (Simulated Lab Services)

If you later escalate from static triage to dynamic observation in a separate analysis VM, **INetSim** simulates DNS, HTTP/HTTPS, SMTP, FTP, and IRC inside the isolated lab network so samples reveal C2 domains/URIs without ever reaching the real internet.

1. **Edit `/etc/inetsim/inetsim.conf`** on the isolated lab host/VM (e.g., `192.168.56.20`):
   ```ini
   service_bind_address   192.168.56.20
   dns_default_ip         192.168.56.20
   start_service          dns
   start_service          http
   start_service          https
   start_service          smtp
   ```
2. **Start INetSim and inspect logs:**
   ```bash
   sudo inetsim
   # Logs are written to /var/log/inetsim/service.log and /var/log/inetsim/report/
   ```
3. **Point the isolated detonation VM's DNS and default gateway** to `192.168.56.20`.
4. **Reminder:** Kairos Triage Lab itself is **static-only** and never executes samples. Keep static triage and any dynamic INetSim detonation strictly separated by snapshots.

---

## 4. Read-Only Sample Transfer from Windows (`PC-Security-Toolkit`)

When moving quarantined files or bundles from **PC-Security-Toolkit** on Windows into the Kali triage VM, always transfer them **read-only** and with execution bits stripped.

### Option A: Read-Only ISO Transfer (Safest — Zero Host/Guest Shared Folder Exposure)
1. On Windows, place the `PC-Security-Toolkit` quarantine bundle (`.zip` or quarantined file) into a staging folder (e.g., `C:\QuarantineStage\`).
2. Package it into a read-only `.iso` image (using `oscdimg`, `mkisofs`, or 7-Zip/ImgBurn).
3. Attach the `.iso` to the Kali VM's virtual CD/DVD drive.
4. Mount it read-only with `noexec,nosuid,nodev` inside Kali:
   ```bash
   sudo mkdir -p /mnt/quarantine
   sudo mount -o ro,noexec,nosuid,nodev /dev/cdrom /mnt/quarantine
   ```
5. In Kairos Triage Lab (`http://127.0.0.1:8787`), open the **Intake** tab and enter `/mnt/quarantine/<bundle-or-file>` in **Read-Only Local Path Intake** (or upload via the file picker).

### Option B: Read-Only Hypervisor Shared Folder
If using VirtualBox/VMware Shared Folders:
1. Mark the shared folder **Read-Only** in the hypervisor settings (never Auto-Mount with write access).
2. Mount it manually inside Kali with strict non-executable flags:
   ```bash
   sudo mkdir -p /mnt/quarantine
   # VirtualBox example:
   sudo mount -t vboxsf -o ro,noexec,nosuid,nodev,uid=$(id -u),gid=$(id -g) QuarantineShare /mnt/quarantine
   ```
3. Unmount `/mnt/quarantine` as soon as triage is complete:
   ```bash
   sudo umount /mnt/quarantine
   ```

---

## 5. Launching Kairos Triage Lab Offline

```bash
cd ~/Kairos-Triage-Lab
./start-kairos.sh
```

Then open `http://127.0.0.1:8787` in the Kali VM's local browser. All reports are saved cleanly under `./cases/<case-id>/report.json` and `./cases/<case-id>/report.md`.
