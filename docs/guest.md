# Guest checks

With a `[guest]` table in the configuration, the watcher also checks the
VM it runs in. These checks rely on the guest's own view, not on the
provider's records.

```toml
[guest]
metadata = "auto"
```

## What is compared

On every poll maoline records:

| Fact | From |
| --- | --- |
| Boot id | `/proc/sys/kernel/random/boot_id` |
| Machine id | `/etc/machine-id` |
| SMBIOS system UUID and serial | `/sys/class/dmi/id/product_uuid`, `product_serial` (root only) |
| Instance id | the metadata service (`169.254.169.254`, OpenStack or OCI) |
| CPU model, microcode, flags | `/proc/cpuinfo` |
| Vendor and product | `/sys/class/dmi/id/sys_vendor`, `product_name` |
| Boot time and clock offset | `CLOCK_REALTIME` minus `CLOCK_BOOTTIME` |

## Events

- **`guest.clone_suspected`** (critical): the machine id is the same, the
  SMBIOS UUID, serial or instance id is not. The disk runs in another VM: a
  clone, a restored snapshot, or a rebuild. Nova sets the SMBIOS UUID to the
  instance id, so even without the metadata service a copy booted as
  another instance shows up, as long as maoline runs as root.
- **`guest.unclean_reboot`** (critical): a new boot id, and the previous
  boot did not stop the watcher: a hard reset, a crash, a power or host
  failure. The event says how long the VM was down.
- **`guest.reboot`** (info): a new boot id after a clean shutdown.
- **`guest.hardware_changed`** (warning): after a reboot, the CPU model,
  microcode, CPU flags or product differ: the VM came back on another host.
- **`guest.clock_jump`** (warning): within one boot, the wall clock moved
  against the boot clock by more than `clock_jump_threshold` seconds. A
  paused VM, a snapshot with memory or a live migration stops the guest for
  a moment, and NTP then steps the clock.
- **`guest.identity_changed`** (warning): the machine id changed.

## The clean-shutdown marker

When the watcher stops (`SIGTERM`, as systemd sends at shutdown), it writes
the marker (the current boot id) into the state database. On the next boot, a marker
for the previous boot means it shut down cleanly. A marker for the current
boot (the watcher was only restarted) is discarded when the watcher
starts.

So the watcher must run until shutdown: as a systemd service with
`Restart=always`. If it crashed and stayed down, the next reboot looks
unclean.

## Requirements

- Linux.
- Root, for the SMBIOS UUID and serial. Without root, clone detection relies
  on the metadata service alone.
- `metadata = "off"` where the metadata service is not reachable, to avoid
  two short timeouts on every poll. On a machine that is not a VM the guest
  checks still detect unclean reboots.
