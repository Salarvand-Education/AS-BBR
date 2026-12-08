# AS-BBR: Automated Network Optimizer Script

AS-BBR is a powerful and user-friendly script designed to optimize your server's network settings for maximum performance. It includes features such as intelligent buffer size adjustments, DNS fixes, MTU optimization, and more. This script is ideal for users who want to enhance their server's network performance with minimal effort.

---

## **Quick Installation**

To quickly install and run the script, use the following command:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Salarvand-Education/AS-BBR/main/AS-BBR.sh)"
```
---

## **Features**
- **Automatic Dependency Installation:** Ensures all required packages (`sudo`, `curl`, `jq`) are installed.
- **Intelligent Network Optimizations:** Dynamically adjusts buffer sizes (`rmem_max`, `wmem_max`), backlog settings, and TCP parameters based on system resources (CPU cores and RAM).
- **DNS Fixing:** Temporarily updates `/etc/resolv.conf` with reliable DNS servers (e.g., Cloudflare or Google DNS).
- **MTU Finder:** Automatically detects the optimal MTU for your network.
- **Full System Update:** Updates and upgrades all installed packages for better stability.
- **Restore Original Settings:** Easily revert all changes made by the script.
- **User-Friendly Menu:** Provides an interactive menu for easy navigation and execution of tasks.

---

## **Adaptive Tuner (optional)**

`AS-Adaptive.sh` samples traffic and resource usage every 5 minutes and adjusts a
small, bounded set of network sysctls to match the load. Changes are applied live
(`sysctl -w`), so **no reboot is needed**, and persisted to
`/etc/sysctl.d/99-as-adaptive.conf` for the next boot.

- **Scale up** on the first busy sample (link utilization, or rate when the NIC
  speed is unknown, or CPU load while the link is not idle).
- **Scale down** only after 30 minutes (6 samples) of idle traffic, so values
  never flap. Never below the baseline it captured on install.
- **Bounded**: `netdev_max_backlog` <= 262144, `somaxconn` <= 65535,
  buffers <= min(RAM/4, 64 MiB). It never raises anything while available RAM
  is under 15%.
- **Owns only**: `netdev_max_backlog`, `somaxconn`, `tcp_max_syn_backlog`,
  `rmem_max`, `wmem_max`, `tcp_rmem`, `tcp_wmem`, `tcp_mem` (+ txqueuelen and
  conntrack max on real pressure).

```bash
# install and enable the 5-minute timer
sudo bash AS-Adaptive.sh --install

# see values, baseline and the last decisions
sudo AS-Adaptive.sh --status

# one sample right now
sudo AS-Adaptive.sh --once --force

# put the baseline back / remove the timer
sudo AS-Adaptive.sh --restore
sudo AS-Adaptive.sh --uninstall
```

Files: state in `/etc/as-adaptive/`, log in `/var/log/as-adaptive.log`,
timer `as-adaptive.timer` (falls back to `/etc/cron.d/as-adaptive` without
systemd).
