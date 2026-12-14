# Threat model

maoline watches for a provider that is careless or does things without
telling you: an unannounced live migration, a reboot, a support engineer
taking a snapshot, an operator booting your disk somewhere else. It does
not, and cannot, prove that a determined provider did nothing.

## What a provider can do without a trace

Everything maoline reads from the provider comes from the provider. The
APIs show what their control plane records for your project, nothing more:

- **Storage-level copies.** An operator who copies a Ceph RBD image, an
  LVM volume or a boot volume backend directly never calls the Nova or
  Cinder API. There is no instance action, no snapshot, no audit event.
- **Memory access.** A hypervisor administrator can read the memory of a
  running VM (`virsh dump`, a debugger on QEMU). Nothing in the guest or
  the API changes.
- **Edited or hidden records.** Instance actions, snapshots and audit
  events are the provider's database. A provider who wants to hide
  something can.
- **Oracle's own access.** OCI's Audit log lists calls made with
  credentials of your tenancy. Oracle's internal operations do not appear
  there (Operator Access Control exists only for some Exadata services).

## What maoline can see

| Signal | Source | Trust |
| --- | --- | --- |
| Instance actions with user and project | Nova API | provider's record |
| `hostId` changes (another compute host) | Nova API | provider's record |
| Snapshots, attachments | Cinder API | provider's record |
| Write calls in your compartments | OCI Audit | provider's record |
| Maintenance events, fault domain changes | OCI Compute | provider's record |
| Hard resets, downtime | inside the VM | your own |
| A disk running in a different VM | inside the VM | your own |
| Different CPU or firmware after a reboot | inside the VM | your own |
| Wall clock jumps (pause, migration, memory snapshot) | inside the VM | your own |

The [guest checks](guest.md) do not depend on the provider's honesty. A
clone booted somewhere else runs maoline too: if it has network access, the
clone reports itself (`guest.clone_suspected`). A provider who boots a copy
offline, or who never boots it, stays invisible.

## What actually protects you

Detection tells you something happened. Prevention makes it not matter:

- **Full disk encryption with a remote unlock** (for example LUKS and an
  SSH server in the initrd): a disk copied at rest is useless without the
  key. It does not help against a memory dump of the running VM.
- **Confidential VMs** (AMD SEV-SNP, Intel TDX) with remote attestation:
  the only protection against the hypervisor reading memory. Check whether
  your provider offers them and verify the attestation yourself.
- **Short-lived credentials on the VM**: whatever a copy of the disk or the
  memory contains expires soon.
- **Canary credentials**: a token on the disk that nothing legitimate uses,
  whose use alerts you, tells you when a copy is being read.

## Limits of the checks themselves

- The first poll records a baseline and reports nothing. Whatever happened
  before is not reported.
- maoline polls (every 5 minutes by default). A short event between two
  polls shows up in the instance actions and the audit log, but not as a
  state change.
- Clock jumps have innocent causes too: a large NTP step after a long
  pause, or a host suspended for maintenance.
- A reboot is "clean" when the watcher was stopped before it. A provider
  who sends an ACPI shutdown request causes a clean reboot; the instance
  action (`reboot`, `stop`) or the audit event is what tells you who did it.
