# Rebuild guide: from bare metal to a working SOC lab

This guide rebuilds the whole lab from a PC with no operating system. It follows the order the lab was originally built in, and every stage ends with a check and a snapshot so you always have a known-good point to return to.

All hardware details and real network settings are left out on purpose. The addresses below are **placeholder defaults**. Swap in your own values using the [addressing plan](#addressing-plan) before you start.

## Contents

0. [Safety rules (read first)](#0-safety-rules-read-first)
1. [What you need](#1-what-you-need)
2. [Install Proxmox VE](#2-install-proxmox-ve)
3. [Create the lab bridges](#3-create-the-lab-bridges)
4. [Build the OPNsense firewall](#4-build-the-opnsense-firewall)
5. [Lock down the lab LAN and verify isolation](#5-lock-down-the-lab-lan-and-verify-isolation)
6. [Build the Wazuh SIEM](#6-build-the-wazuh-siem)
7. [Build the Windows endpoints](#7-build-the-windows-endpoints)
8. [Install Sysmon and enroll the Windows agents](#8-install-sysmon-and-enroll-the-windows-agents)
9. [Build the isolated attack network](#9-build-the-isolated-attack-network)
10. [Build the Kali attacker](#10-build-the-kali-attacker)
11. [Build the vulnerable target](#11-build-the-vulnerable-target)
12. [First end-to-end test](#12-first-end-to-end-test)
13. [Baseline snapshots and day-to-day routine](#13-baseline-snapshots-and-day-to-day-routine)
- [Troubleshooting](#troubleshooting)

---

## 0. Safety rules (read first)

These rules apply to every step in this guide and every exercise afterwards.

1. **The home network is never reachable from the lab.** The OPNsense LAN and ATTACK interfaces each have a logged **block to the home subnet** rule that sits *above* every allow rule. You verify it with connection tests (section 5) before any attack tooling exists.
2. **The Proxmox host has no address on the lab bridges.** Only OPNsense connects the lab to the outside, so the firewall rules are the only way in or out.
3. **Snapshot before every exercise.** Every target and the attacker need a clean snapshot before you start, and you roll targets back when you're done.
4. **Cut internet access when running anything live or malicious.** Disable the lab LAN's allow rule (this takes the lab offline), keep the attack network's temporary internet rule off, and for live malware also disconnect the OPNsense WAN NIC in Proxmox (see section 13).
5. **Only target machines in this lab.** Never home devices, never anything on the internet. Every target is a VM you built and own.
6. **Use licensed software only.** Windows VMs use Microsoft's free evaluation ISOs, which are licensed for test labs.

---

## 1. What you need

### Hardware (generic minimums)

| Item | Minimum | Comfortable |
| --- | --- | --- |
| CPU | 64-bit x86 with virtualization (Intel VT-x / AMD-V) | 6+ cores |
| RAM | 16 GB (run one Windows VM at a time) | 32 GB or more |
| Storage | 256 GB SSD | 500 GB+ NVMe SSD |
| Network | 1 wired Ethernet port, cabled to your home router | |
| Install media | 8 GB+ USB stick | |
| Admin workstation | Any PC or laptop on the home network with a browser | |

Keep the lab disk under about 80% full. Snapshots and thin-provisioned disks grow over time.

### Downloads

| What | Where |
| --- | --- |
| Proxmox VE ISO | proxmox.com → Downloads → Proxmox VE ISO Installer |
| USB writer | Rufus (Windows) or balenaEtcher (macOS/Linux) |
| OPNsense DVD image (amd64) | opnsense.org → Download. It arrives as `.iso.bz2`; extract it with 7-Zip or `bunzip2`, not the OS's built-in archive viewer |
| Ubuntu Server 24.04 LTS | releases.ubuntu.com/24.04/ (the file ending `-live-server-amd64.iso`) |
| Windows Server 2022 evaluation | Microsoft Evaluation Center |
| Windows 11 Enterprise evaluation | Microsoft Evaluation Center (choose the **Enterprise** evaluation ISO, not the consumer download) |
| VirtIO drivers for Windows | `https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso` |
| Kali Linux installer (64-bit) | kali.org → Get Kali → Installer Images |
| Metasploitable 2 | SourceForge, "Metasploitable2" project |

You can pull most ISOs straight onto Proxmox with **Download from URL** later, so only the Proxmox ISO has to be downloaded to your workstation first.

### Addressing plan

Fill this in before you start. The defaults are placeholders, not the original lab's values.

| Item | Placeholder default | Your value |
| --- | --- | --- |
| Home subnet | `192.168.1.0/24` | |
| Home router (gateway, DNS) | `192.168.1.1` | |
| Proxmox host (static, outside the router's DHCP range) | `192.168.1.10` | |
| Admin workstation (reserve it in the router) | `192.168.1.50` | |
| OPNsense WAN (DHCP, reserved in the router) | `192.168.1.20` | |
| Lab LAN subnet / OPNsense LAN | `10.0.10.0/24` / `10.0.10.1` | |
| Lab LAN DHCP range | `10.0.10.100` to `10.0.10.199` | |
| Wazuh SIEM (static) | `10.0.10.5` | |
| Windows Server 2022 (static) | `10.0.10.11` | |
| Windows 11 | DHCP | |
| Attack subnet / OPNsense ATTACK | `10.0.20.0/24` / `10.0.20.1` | |
| Kali attacker (static) | `10.0.20.10` | |
| Vulnerable target (static) | `10.0.20.20` | |

**Rule of thumb:** the lab subnets must not overlap your home subnet. Using the `10.x` range for the lab and `192.168.x` for home also makes logs easy to read at a glance.

### VM plan

| VM ID | Name | Bridge(s) | vCPU | RAM | Disk |
| --- | --- | --- | --- | --- | --- |
| 100 | opnsense | vmbr0 (WAN), vmbr1 (LAN), vmbr2 (ATTACK) | 2 | 2 GB | 16 GB |
| 110 | wazuh | vmbr1 | 4 | 8 GB | 60 GB |
| 120 | ws2022 | vmbr1 | 2 | 4 GB | 50 GB |
| 121 | win11 | vmbr1 | 2 | 4 GB | 64 GB |
| 130 | kali | vmbr2 | 2 | 4 GB | 40 GB |
| 131 | target | vmbr2 | 1 | 512 MB | imported |

On a 16 GB host you can't run everything at once. During exercises, run OPNsense, Wazuh, the attacker and **only the Windows VM you're targeting**.

---

## 2. Install Proxmox VE

### 2a. Prepare the PC

1. Enter the firmware setup (usually F1, F2, F10, F12 or Del at power-on).
2. Enable **CPU virtualization** (Intel VT-x / AMD-V, sometimes called SVM) and, if offered, **VT-d / IOMMU**.
3. Set the boot mode to **UEFI**. If the installer won't boot later, temporarily disable **Secure Boot**.
4. Set the USB stick as a boot option, or use the one-time boot menu.
5. Plug the PC into your home router with an Ethernet cable.

### 2b. Write the installer to USB

- **Rufus (Windows):** select the Proxmox ISO, and when prompted choose **Write in DD Image mode**.
- **balenaEtcher (macOS/Linux):** select the ISO and the USB stick, then Flash.

### 2c. Run the installer

1. Boot from the USB stick and choose **Install Proxmox VE (Graphical)**.
2. Accept the EULA.
3. **Target harddisk:** select the SSD you want Proxmox on. The default filesystem (**ext4**) is fine for a single disk. This erases the disk.
4. **Location and time zone:** set your country, time zone and keyboard.
5. **Password and email:** set a strong `root` password and store it in a password manager. The email can be any address you read.
6. **Management network:**
   - Interface: the wired NIC
   - Hostname (FQDN): `pve.lab.local`
   - IP address (CIDR): `192.168.1.10/24` (static, outside your router's DHCP range)
   - Gateway: `192.168.1.1`
   - DNS server: `192.168.1.1`
7. Review the summary and click **Install**. Remove the USB stick when it reboots.

### 2d. First login and updates

1. From the admin workstation, browse to `https://192.168.1.10:8006`. Accept the self-signed certificate warning. On macOS, if the page won't load but `ping` works, allow your browser under **System Settings → Privacy & Security → Local Network**.
2. Log in as `root`, realm **Linux PAM**. Dismiss the "No valid subscription" notice.
3. Go to **your node → Updates → Repositories**:
   - Select each **enterprise** repository (Proxmox VE and Ceph) and click **Disable**.
   - Click **Add**, choose **No-Subscription**, and click **Add**.
4. Go to **Updates → Refresh**, then **Upgrade**. In the shell window that opens, confirm with `y`. Reboot the node if a new kernel was installed.
5. Optional: in your home router, reserve `192.168.1.10` for the Proxmox host so nothing else ever takes it.

**Check:** the node's **Summary** page shows CPU, RAM and storage, and **Updates** shows no pending packages.

---

## 3. Create the lab bridges

Proxmox creates `vmbr0` during install. It's attached to the physical NIC and the home network. Now add two internal bridges that have **no physical port and no IP address**, so the host itself can't be reached from the lab.

1. **Your node → System → Network → Create → Linux Bridge.**
2. Name `vmbr1`. Leave **IPv4/CIDR**, **Gateway** and **Bridge ports** empty. Keep **Autostart** ticked. Comment: `lab LAN`.
3. Repeat for `vmbr2`, comment `attack`. (You can create this now or in section 9.)
4. Click **Apply Configuration**.

**Check:** `vmbr1` and `vmbr2` show **Active: Yes**, with no ports and no CIDR.

---

## 4. Build the OPNsense firewall

### 4a. Get the ISO onto Proxmox

1. Extract the downloaded `.iso.bz2` on your workstation (7-Zip → Extract Here, or `bunzip2`).
2. **local (pve) → ISO Images → Upload**, select the `.iso` and wait for **TASK OK**.

### 4b. Create the VM

**Create VM**, then:

| Tab | Setting |
| --- | --- |
| General | VM ID `100`, Name `opnsense`, tick **Advanced** → **Start at boot** |
| OS | ISO = OPNsense ISO, Guest OS type **Other** |
| System | Defaults, SCSI controller **VirtIO SCSI single** |
| Disks | Bus **SCSI** (change it from IDE if offered), storage `local-lvm`, **16 GB**, tick **Discard** |
| CPU | 2 cores, type **host** |
| Memory | 2048 MB, untick **Ballooning Device** |
| Network | Bridge **vmbr0**, model **VirtIO**, untick **Firewall** |
| Confirm | Leave **Start after created** unticked |

Then **Hardware → Add → Network Device**: bridge **vmbr1**, model **VirtIO**, untick Firewall.

You should now have `net0 = vmbr0` (becomes WAN, `vtnet0`) and `net1 = vmbr1` (becomes LAN, `vtnet1`).

### 4c. Install OPNsense

1. **Start** the VM and open **Console**. Wait for the login prompt.
2. Log in as `installer`, password `opnsense`.
3. Keep the default keymap, choose **Install (UFS)**, select the 16 GB disk and confirm.
4. Set a strong **root password**, then choose **Complete Install**.
5. **Shut the VM down first**, then in Proxmox set **Hardware → CD/DVD Drive → Do not use any media**. (Ejecting the ISO while the installer is still running causes a harmless "pager read error" on reboot.)
6. In **Options → Boot Order**, put the 16 GB disk (`scsi0`, or `ide0` if Proxmox used IDE) first and untick the network devices. Start the VM.

### 4d. Assign interfaces

Log in on the console as `root`.

1. Option **1) Assign interfaces**: No to LAGGs, No to VLANs. WAN = `vtnet0`, LAN = `vtnet1`, leave optional blank, confirm.
2. Option **2) Set interface IP address** → **LAN**:
   - DHCP: **No**. IP `10.0.10.1`, subnet bits `24`
   - Upstream gateway: blank. IPv6: none
   - Enable DHCP server on LAN: **Yes**, range `10.0.10.100` to `10.0.10.199`
   - Revert web GUI to HTTP: **No**
3. WAN stays on **DHCP** from your home router. The console menu now shows the WAN address.
4. In your home router, create a **DHCP reservation** for the OPNsense WAN MAC (from Proxmox **Hardware → net0**) so the WAN address never changes. Reserve your admin workstation's address too.

### 4e. First access to the web GUI

The GUI only answers on the LAN, and nothing is on the LAN yet, so open a temporary path from the admin workstation.

1. On the console, choose **8) Shell** and run `pfctl -d`. This turns packet filtering off until the next rule reload.
2. On the admin workstation, browse to `https://<OPNsense WAN IP>` and log in as `root`. If the setup wizard appears, you can complete it (keep LAN at `10.0.10.1`) or skip it.
3. **Interfaces → WAN:** untick **Block private networks** and **Block bogon networks** (your "internet" side is a private home subnet). Save → **Apply**.
4. **Firewall → Rules → WAN → +**:
   - Action **Pass**, Protocol **TCP**
   - Source: **Single host** = admin workstation IP (`192.168.1.50`)
   - Destination: **This Firewall**, port **HTTPS**
   - Advanced: tick **Disable reply-to**. The workstation is on the same subnet as WAN, so without this OPNsense sends replies via the home router and the connection fails.
   - Description: `GUI from admin workstation`
   - Save → **Apply**. Applying turns packet filtering back on, and this rule keeps you in.
5. **System → Firmware → Updates:** check for updates and install them. Reboot if asked.

**Check:** reload the GUI from the admin workstation after the reboot. It still loads, and any other home device can't reach it.

Snapshot `opnsense` as `base-install`.

---

## 5. Lock down the lab LAN and verify isolation

Do this **before** building anything that will be attacked.

### 5a. Home network alias

**Firewall → Aliases → +**: Name `HOME_NET`, Type **Network(s)**, Content `192.168.1.0/24`. Save → **Apply**.

### 5b. LAN rules, in this order

**Firewall → Rules → LAN.** Rules are evaluated top to bottom and the first match wins.

| # | Action | Protocol | Source | Destination | Port | Log | Description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Pass | TCP/UDP | LAN net | LAN address | DNS (53) | | Allow DNS to firewall |
| 2 | Block | any | LAN net | `HOME_NET` | any | ✓ | Block lab to home |
| 3 | Pass | IPv4 any | LAN net | any | any | | Default allow LAN to any (**disable during exercises**) |

- Keep the anti-lockout rule that OPNsense adds automatically.
- **Disable or delete the default IPv6 allow rule** if one exists. With no IPv6 allow rule, the default deny drops all lab IPv6 traffic, which closes a path around the IPv4 rules.
- `HOME_NET` covers the router, every home device and the Proxmox admin page.

Click **Apply changes**.

### 5c. Verify isolation

You'll repeat this test from a lab VM in section 7, once one exists. If you want to check now, create a small Debian LXC container on `vmbr1` (DHCP) and run from it:

```bash
# Each of these must FAIL (time out)
nc -zv -w 5 192.168.1.1 80
nc -zv -w 5 192.168.1.10 8006
# This must SUCCEED (internet still works)
ping -c 3 1.1.1.1
```

Then open **Firewall → Log Files → Live View**. The blocked attempts appear in red against "Block lab to home".

Snapshot `opnsense` as `baseline-rules`.

---

## 6. Build the Wazuh SIEM

### 6a. Get the ISO

**local (pve) → ISO Images → Download from URL.** Paste the direct link to the file ending `-live-server-amd64.iso` from `releases.ubuntu.com/24.04/` (not the ubuntu.com download page, which returns an HTML page). After **Query URL**, the type should be an ISO image of about 3 to 4 GB and the file name should start with `ubuntu-24.04`.

### 6b. Create the VM

| Tab | Setting |
| --- | --- |
| General | VM ID `110`, Name `wazuh`, **Start at boot** |
| OS | Ubuntu ISO, type **Linux** |
| System | Defaults, tick **Qemu Agent** |
| Disks | SCSI, `local-lvm`, **60 GB**, tick **Discard** and **SSD emulation** |
| CPU | 4 cores, type **host** |
| Memory | 8192 MB, ballooning off (Wazuh struggles below 8 GB) |
| Network | **vmbr1**, VirtIO, untick Firewall |

### 6c. Install Ubuntu Server

1. Start the VM, open **Console**, choose **Try or Install Ubuntu Server**. If it offers an installer update, **Continue without updating** is fine.
2. Install type **Ubuntu Server** (not minimized).
3. Network: select the NIC → **Edit IPv4 → Manual**:
   - Subnet `10.0.10.0/24`, Address `10.0.10.5`
   - Gateway `10.0.10.1`, Name servers `10.0.10.1`
4. Storage: **Use an entire disk**, and **untick "Set up this disk as an LVM group"** so the whole disk is used.
5. Profile: server name `wazuh`, your own username and a strong password.
6. Skip Ubuntu Pro. Tick **Install OpenSSH server**. No snaps.
7. When it finishes, **shut the VM down** (don't reboot into the installer again), set **CD/DVD Drive → Do not use any media**, make `scsi0` first in **Options → Boot Order**, and start it.

### 6d. Enable a console you can paste into

The default noVNC console can't paste. Set up the serial console once:

```bash
sudo systemctl enable --now serial-getty@ttyS0.service   # capital S, zero
sudo poweroff
```

In Proxmox: **Hardware → Add → Serial Port**, port `0`. Start the VM, then choose **Console ▾ → xterm.js** and press Enter for a login prompt. Paste works there.

### 6e. Update and install Wazuh

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y qemu-guest-agent
ping -c 3 1.1.1.1
```

Take a snapshot `ubuntu-clean`.

Open the **Wazuh Quickstart** page on documentation.wazuh.com and use the exact version number from its install command. It looks like this:

```bash
curl -fL -o wazuh-install.sh https://packages.wazuh.com/<version>/wazuh-install.sh
ls -l wazuh-install.sh        # confirm the file was saved
sudo bash ./wazuh-install.sh -a
```

This takes 10 to 20 minutes. At the end it prints **User: admin** and a **password**. Store it in your password manager straight away. If you lose it:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A1 "'admin'"
```

Stop accidental upgrades from breaking the stack (Wazuh recommends this for all-in-one installs):

```bash
sudo sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
```

**Check:** `active` three times.

### 6f. Reach the dashboard from the admin workstation

The workstation can't reach the lab directly, so add one port forward that only it can use.

**Firewall → NAT → Destination NAT (Port Forward) → +**:

- Interface **WAN**, TCP/IP **IPv4**, Protocol **TCP**
- Source: **Single host** = admin workstation IP
- Destination: **WAN address**, port `8443`
- Redirect target: `10.0.10.5`, port **HTTPS (443)**
- Description `Wazuh dashboard from admin workstation`
- Filter rule association: **Add associated filter rule**

Save → **Apply**. Then edit the associated rule in **Firewall → Rules → WAN**, tick **Disable reply-to** under Advanced, Save → **Apply**.

**Check:** `https://<OPNsense WAN IP>:8443` loads the Wazuh login from the admin workstation. Log in as `admin`.

### 6g. Optional: a Linux test agent

Create a small Debian LXC container on `vmbr1` (DHCP). In the Wazuh dashboard, use **Agents → Deploy new agent**, pick Linux/DEB, set the server address to `10.0.10.5`, and run the commands it generates inside the container. Then test an alert:

```bash
sudo useradd testuser && sudo userdel testuser
```

**Check:** the agent shows **Active**, and a "New user added to the system" alert appears within a minute or two.

Snapshots: `wazuh` → `wazuh-installed`; `opnsense` → `wazuh-forward`.

---

## 7. Build the Windows endpoints

### 7a. Load the ISOs

In **local (pve) → ISO Images**:

- **Upload** the Windows Server 2022 evaluation ISO and the Windows 11 Enterprise evaluation ISO.
- **Download from URL** the `virtio-win.iso` link from section 1.

All three must appear in the list before you continue. The Create VM dropdowns only show ISOs already in storage.

### 7b. Windows Server 2022

**Create VM:**

| Tab | Setting |
| --- | --- |
| General | VM ID `120`, Name `ws2022` |
| OS | Storage **local**, Server 2022 ISO. Type **Microsoft Windows**, version **11/2022/2025**. Tick **Add additional drive for VirtIO drivers** → `virtio-win.iso` |
| System | Machine **q35**, BIOS **OVMF (UEFI)**, **Add EFI Disk** (local-lvm, Pre-Enroll keys ticked), **Add TPM** (local-lvm, v2.0), **Qemu Agent**, SCSI controller **VirtIO SCSI single** |
| Disks | SCSI, local-lvm, **50 GB**, Discard |
| CPU | 2 cores, type **host** |
| Memory | 4096 MB |
| Network | **vmbr1**, VirtIO |

**Install:**

1. Start → Console. Press a key at "Press any key to boot from CD". If you miss it, click **Reset**.
2. **Install now** → **Windows Server 2022 Standard Evaluation (Desktop Experience)** → Custom.
3. The disk list is empty. **Load driver → Browse →** the **virtio-win** CD (not the Windows CD) → `vioscsi` → `2k22` → `amd64` → OK. Select **Red Hat VirtIO SCSI pass-through controller** → Next. Pick the disk → Next.
4. Set the Administrator password.

**After first login** (use the console's side panel to send Ctrl+Alt+Del):

1. From the virtio CD, run **virtio-win-guest-tools.exe**. This installs the network driver and guest agent.
2. Static IP (**Win+R → `ncpa.cpl`** → Ethernet → IPv4): IP `10.0.10.11`, mask `255.255.255.0`, gateway `10.0.10.1`, DNS `10.0.10.1`.
3. Rename the PC to `WS2022` and restart.
4. Run Windows Update.

**Check, and verify isolation** (PowerShell):

```powershell
ping 10.0.10.5                                   # Wazuh: replies
ping example.com                                 # internet: replies
Test-NetConnection 192.168.1.1  -Port 80         # home router: TcpTestSucceeded False
Test-NetConnection 192.168.1.10 -Port 8006       # Proxmox: TcpTestSucceeded False
```

Both `Test-NetConnection` lines **must** fail. If either succeeds, stop and fix the LAN rule order in section 5 before going further. Confirm the red blocks in OPNsense Live View.

Shut down and snapshot `ws2022` as `clean-install`.

### 7c. Windows 11 Enterprise

Same as the server, with these differences:

- VM ID `121`, Name `win11`, Windows 11 Enterprise evaluation ISO, **64 GB** disk. TPM v2.0 is required.
- Edition: **Windows 11 Enterprise Evaluation**. If you only see Home/Pro, you uploaded the consumer ISO; swap it for the evaluation ISO.
- Disk driver path: `vioscsi` → **`w11`** → `amd64`.
- Out-of-box setup: the network isn't up yet, so choose **I don't have internet → Continue with limited setup** and create a local account. If there's no skip option, press **Shift+F10** and run:

  ```
  reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f
  shutdown /r /t 0
  ```

- After login: run the guest tools, rename the PC to `WIN11`, leave it on **DHCP** (it gets an address in `10.0.10.100–199`), run Windows Update, and run the same ping and `Test-NetConnection` checks.

Snapshot `win11` as `clean-install`.

---

## 8. Install Sysmon and enroll the Windows agents

Do this on **both** Windows VMs. The Proxmox console doesn't pass the clipboard, so type the commands, or press **Win+X then A** to open an admin PowerShell quickly.

### 8a. Sysmon with the SwiftOnSecurity config

```powershell
New-Item -ItemType Directory C:\Tools\Sysmon -Force
cd C:\Tools\Sysmon
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath . -Force
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig.xml
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```

**Check:**

```powershell
Get-Service Sysmon64
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5
```

### 8b. Wazuh agent

In the Wazuh dashboard, use **Agents → Deploy new agent → Windows**, set the server address to `10.0.10.5` and the agent name (`WS2022` or `WIN11`), and run the PowerShell command it generates. It downloads the MSI matching your manager version and installs it with `WAZUH_MANAGER` set. Then start the service:

```powershell
NET START WazuhSvc
```

### 8c. Collect Sysmon events

Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` (Notepad as Administrator) and add this inside `<ossec_config>`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then:

```powershell
Restart-Service WazuhSvc
```

**Check:** both agents show **Active** in the dashboard, and Threat Hunting shows events with `data.win.system.channel` = `Microsoft-Windows-Sysmon/Operational`.

Snapshots: `ws2022`, `win11` and `wazuh` → `sysmon-agents`.

---

## 9. Build the isolated attack network

### 9a. Bridge and firewall NIC

1. If you didn't already, create `vmbr2` (no ports, no IP) as in section 3.
2. **opnsense → Hardware → Add → Network Device**: bridge **vmbr2**, VirtIO, untick Firewall. Reboot OPNsense.
3. **Interfaces → Assignments**: add `vtnet2`, Save. Open the new interface, tick **Enable**, rename it `ATTACK`, set **Static IPv4** `10.0.20.1/24`. Save → **Apply**.
4. Leave **DHCP off** on ATTACK. Attack VMs use static addresses.

### 9b. ATTACK rules, in this order

**Firewall → Rules → ATTACK:**

| # | Action | Protocol | Source | Destination | Log | Description |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Block | any | ATTACK net | `HOME_NET` | ✓ | attack never reaches home |
| 2 | Block | any | ATTACK net | This Firewall | ✓ | no access to OPNsense |
| 3 | Block | any | ATTACK net | `10.0.10.5/32` | ✓ | no access to Wazuh |
| 4 | Pass | any | ATTACK net | LAN net | ✓ | attack the lab |
| 5 | Pass | any | ATTACK net | any | | TEMP internet for attacker updates (**Disabled** by default) |

Click **Apply changes**, then confirm the order: all blocks above both passes, rule 5 greyed out.

The automatic rules OPNsense shows at the top (default deny, IPv6 RFC4890 ICMP) are normal and link-local only.

Snapshot `opnsense` as `attack-net`.

---

## 10. Build the Kali attacker

1. **ISO:** in **ISO Images → Download from URL**, paste the 64-bit **Installer** image link from kali.org.
2. **Create VM:** VM ID `130`, Name `kali`, type **Linux**, **Qemu Agent**, 40 GB disk with Discard, 2 cores type host, 4096 MB, network **vmbr2** (double-check it's not vmbr1).
3. **Temporary internet:** the vulnerable target doesn't exist yet, so it's safe to **enable rule 5** (TEMP internet) on ATTACK → Apply.
4. **Install** (Console → Graphical install). There's no DHCP, so choose **Configure network manually**:
   - IP `10.0.20.10/24`, gateway `10.0.20.1`
   - Name server `1.1.1.1` (rule 2 blocks DNS to OPNsense, by design)
   - Partitioning: guided, entire disk, one partition. GRUB to the VM's disk.
5. **After first login:**

   ```bash
   sudo apt update && sudo apt full-upgrade -y
   systemctl status qemu-guest-agent   # Kali ships it; it should be active after a cold start
   ```

6. **Disable rule 5** → Apply. Check it's off: `ping -c 2 1.1.1.1` must fail.

Snapshot `kali` as `clean-install`.

> Rule 5 is only ever enabled for attacker updates, and **never while the vulnerable target is running**.

---

## 11. Build the vulnerable target

Metasploitable 2 ships as a VMware disk, so import it from the **Proxmox Shell** (node → **>_ Shell**). The download is just a zip on the host; nothing in it runs there.

```bash
mkdir -p /root/msf && cd /root/msf
wget -O ms2.zip "https://sourceforge.net/projects/metasploitable/files/Metasploitable2/metasploitable-linux-2.0.0.zip/download"
apt install -y unzip && unzip ms2.zip

qm create 131 --name target --memory 512 --cores 1 --ostype l26 --net0 e1000,bridge=vmbr2
qm disk import 131 /root/msf/Metasploitable2-Linux/Metasploitable.vmdk local-lvm
qm set 131 --ide0 local-lvm:vm-131-disk-0 --boot order=ide0
```

Before starting it, open **target → Hardware** and confirm the network device says **bridge=vmbr2**. This VM must **never** be attached to `vmbr0` or `vmbr1`.

Start it, log in on the console (`msfadmin` / `msfadmin`), and set a static IP:

```bash
sudo nano /etc/network/interfaces
```

```
auto eth0
iface eth0 inet static
  address 10.0.20.20
  netmask 255.255.255.0
  gateway 10.0.20.1
```

```bash
sudo /etc/init.d/networking restart
```

**Check:** from Kali, `ping -c 2 10.0.20.20` replies.

Snapshot `target` as `clean`, then remove the download: `rm -rf /root/msf`.

---

## 12. First end-to-end test

This proves the whole chain: attacker → firewall → target → SIEM, with home and internet blocked.

1. **Enter attack mode** (see section 13): snapshots exist, the LAN "default allow" rule is **disabled**, rule 5 on ATTACK is **off**. Run OPNsense, Wazuh, Kali, the target and **WS2022** only.
2. **Walls hold.** From Kali, both must fail:

   ```bash
   ping -c 2 192.168.1.1
   ping -c 2 1.1.1.1
   ```

   Live View (filter `10.0.20.10`) shows red blocks, the home one on "attack never reaches home".
3. **Scan the target** (same subnet, doesn't cross the firewall):

   ```bash
   nmap -sV 10.0.20.20
   ```

4. **Scan WS2022 through the firewall:** `nmap -Pn 10.0.10.11`. Live View shows green passes on "attack the lab".
5. **Allow SMB from the attack net only** on WS2022 (Windows Firewall only allows SMB from its own subnet by default):

   ```powershell
   New-NetFirewallRule -DisplayName LabSMB -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.0.20.0/24 -Action Allow
   ```

6. **Trigger a detection.** From Kali:

   ```bash
   smbclient -L //10.0.10.11 -U fakeuser%wrongpass
   ```

   It fails with `NT_STATUS_LOGON_FAILURE`. In Wazuh, WS2022's events show **"Logon failure - Unknown user or bad password"** (Windows event 4625) from `10.0.20.10`.
7. **Leave attack mode** (section 13).

Snapshots: `ws2022` → `attack-ready` (includes LabSMB).

---

## 13. Baseline snapshots and day-to-day routine

### Baseline snapshots

| VM | Snapshot(s) |
| --- | --- |
| opnsense | `base-install`, `baseline-rules`, `wazuh-forward`, `attack-net` |
| wazuh | `ubuntu-clean`, `wazuh-installed`, `sysmon-agents` |
| ws2022 | `clean-install`, `sysmon-agents`, `attack-ready` |
| win11 | `clean-install`, `sysmon-agents` |
| kali | `clean-install` |
| target | `clean` |

For a full offline copy, also set up **Datacenter → Backup** (vzdump) to an external disk or NAS. Snapshots live on the same disk as the VMs and won't survive a disk failure.

### Attack-mode routine (every exercise)

**Before**
1. Confirm a clean snapshot exists for every target and the attacker. Take a fresh one if you've changed anything.
2. OPNsense → **Firewall → Rules → LAN** → disable **Default allow LAN to any** → **Apply**. The whole lab is now offline.
3. Confirm ATTACK rule 5 (TEMP internet) is **disabled**.
4. Start only the VMs the exercise needs.

**During**
- Target only lab addresses (`10.0.10.x`, `10.0.20.x`). Never `192.168.1.x` or anything on the internet.

**After**
1. **Roll targets back first** (for example WS2022 → `attack-ready`, target → `clean`).
2. Then re-enable the LAN allow rule → **Apply**.

### Live malware: full air gap

On top of the routine above:

1. **opnsense → Hardware → net0 (vmbr0) → Edit → tick Disconnect.** This unplugs the firewall's WAN, so nothing in the lab has any route out, even if a rule is misconfigured.
2. Detonate only on a VM you'll roll back, and never copy samples onto the Proxmox host or your workstation.
3. Roll back every VM that touched the sample, then untick **Disconnect** on net0.

---

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "pager read error" after the OPNsense install reboot | The ISO was ejected while the installer was running. Stop the VM, put the disk first in Boot Order, start again |
| OPNsense Boot Order shows only `ide0`/`ide2` | Guest OS "Other" defaulted the disk to IDE. `ide0` is the disk; put it first. It works fine for a firewall |
| Can't reach the OPNsense GUI or Wazuh on :8443 | The WAN IP or the workstation IP changed. Check the WAN address on the OPNsense console and reserve both in the router. Make sure **Disable reply-to** is ticked on the WAN rules |
| Proxmox loads on one machine but not a Mac on Wi-Fi | Allow the browser in macOS **Local Network** settings; check you're not on a guest network with client isolation |
| Ubuntu installer boots again after install | The CD is still first in the boot order. Stop, remove the ISO, put `scsi0` first |
| Download from URL says `text/html` | You pasted a web page link. Use the direct link to the `.iso` file |
| `wazuh-install.sh: No such file or directory` | The download failed or the version in the URL is wrong. Use `curl -fL -o` and the exact version from the Wazuh Quickstart page |
| Can't paste into a Linux VM console | Enable `serial-getty@ttyS0`, add a serial port, use xterm.js (section 6d) |
| Windows installer shows no disks | Load the `vioscsi` driver from the **virtio-win** CD (`2k22` for Server, `w11` for Windows 11) |
| No virtio-win.iso in the Create VM dropdown | It isn't in ISO storage yet, or the OS tab's Storage isn't set to `local` |
| Only Home/Pro editions offered for Windows 11 | You have the consumer ISO. Use the Enterprise evaluation ISO |
| `smbclient` times out instead of failing logon | Windows Firewall drops SMB from another subnet. Add the scoped `LabSMB` rule (section 12) |
| Host RAM above ~90% | Run only the Windows VM you're targeting; lower Wazuh to 6 GB if needed |
