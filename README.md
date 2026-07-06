# IoD-FPGA-PUF: Reaching the Zynq UltraScale+ On-Chip PUF from PetaLinux

Open-source code for the paper
**"A Full-Stack Secure Internet-of-Drones System: FPGA-Based PUF Identity and
Zero-Trust Cloud Authorization."**

This repository releases the **hardware-access layer** of our PUF-anchored
Internet-of-Drones (IoD) design: the boot-time and Linux-side glue that lets a
running **PetaLinux** system obtain a key sealed by the **on-chip Physical
Unclonable Function (PUF)** of an AMD Zynq UltraScale+ MPSoC. The full PUF-based
zero-trust authenticated key-exchange (AKE) stack is released separately.
The implementation of the AKE algorithm is released on [LiteZero](https://github.com/kuanting/litezero) repo.

---

## Challenges

On Zynq UltraScale+, the PUF was designed to **protect the device**, not to be a
general-purpose crypto engine. The vendor flow (AMD **XAPP1333**) uses the PUF
only to regenerate a device-unique **Key Encryption Key (KEK)** that the
**BootROM** uses to decrypt a *black key* during **secure boot**. The KEK lives
inside the Configuration Security Unit (CSU), is bound to the AES engine by
hardware, and is **never exposed to the Processing System (PS)**. There is no
supported path for a normal Linux userspace to ask the CSU to wrap or unwrap a
key after boot.

We bridge that gap. The mechanism in this repo lets a fielded drone running
PetaLinux use the on-chip PUF as the root of trust for its long-term identity —
without any external secure element. Concretely we had to solve three problems
that the stock flow does not cover:

1. **Re-open the CSU/JTAG debug path under secure boot.** Once `RSA_EN` is
   burned, the PUF/AES path is locked down. We re-enable the debug/CSU interface
   from authenticated software so the provisioning application can drive the PUF
   (see [`main.c`](vitis-externalkeystorage/src/main.c), `csu_jtag_debug_unlock()`).
2. **Run the PUF wrap/unwrap from software and persist the result.** A bare-metal
   provisioning application regenerates the KEK, wraps the user key as an
   AES-256-GCM **black key**, and writes the encrypted blob to the SD card.
3. **Hand the result off to Linux.** A console command (`pufboot`) switches the
   FAT boot images and soft-resets so the BootROM chain-loads PetaLinux, and a
   systemd one-shot service imports the PUF-sealed key into the root filesystem.

The result: the only silicon that can produce the KEK — and therefore unwrap the
black key — is the exact die that registered it, yet the unwrapped material is
available to the Linux application that runs the AKE protocol.

> **Threat-model note.** The PUF KEK still never leaves the CSU. What crosses
> into Linux is the *PUF-sealed black key blob*, which is useless on any other
> die. See the paper for the full adversary model and the brief, controlled
> window in which the unwrapped scalar exists in volatile PS memory.

---

## What is in this repository

```text
iod-fpga-puf/
├── README.md
├── vitis-externalkeystorage/        # Bare-metal provisioning app (extends XAPP1333)
│   └── src/
│       ├── main.c                   # PUF wrap/unwrap menu, CSU unlock, pufboot hand-off
│       └── main.h
└── petalinux/                       # Linux-side key import
    └── recipes-apps/
        └── puf-key-import/
            ├── puf-key-import.bb     # Yocto/PetaLinux recipe
            └── files/
                ├── puf-key-import          # import script (SD boot partition -> rootfs)
                └── puf-key-import.service  # systemd one-shot unit
```

### What is intentionally **not** included

This repo is the *access mechanism only*. The following are released separately
or must be obtained from AMD:

- The PUF/CSU primitives `puf_encrypt()` / `puf_decrypt()` and `puf_user_data.*`,
  the `profiler.*` helpers, and the BSP/platform export. These come from the
  **XAPP1333 reference design** (download from AMD; see *References*). Drop them
  next to `main.c`/`main.h` in the `ExternalKeyStorage` application.
- The full PUF-based zero-trust AKE protocol (ECDH/ECDSA, cloud authorization
  tokens, MAVLink command gating) — **released later**.
- Generated boot images, private keys, eFUSE/PUF helper data, and complete
  PetaLinux build outputs.

---

## Prerequisites

| Item | Requirement |
| --- | --- |
| Board | ZCU102 / ZCU104 or compatible Zynq UltraScale+ MPSoC |
| Tools | AMD Vitis + PetaLinux 2022.2 (matched versions) |
| Reference design | A working **XAPP1333** `ExternalKeyStorage` project (PUF registration + black-key boot) |
| Provisioning | PUF registered into eFUSE and `RSA_ENABLE` programmed per XAPP1333 (irreversible — read the warnings) |
| Boot/rootfs | SD boot, FAT boot partition (`mmcblk0p1`) + ext4 rootfs (`mmcblk0p2`, e.g. `root=/dev/mmcblk0p2`) |

> ⚠️ **eFUSE programming is irreversible.** Burning the PUF helper data and
> `RSA_ENABLE` permanently changes the device and disables some non-secure debug
> features. Follow XAPP1333 / XAPP1319 exactly and validate on a sacrificial
> board first.

---

## Part 1 — Bare-metal provisioning application (Vitis)

Copy the two source files into your XAPP1333 `ExternalKeyStorage` application,
replacing the stock demo `main`:

```text
vitis-externalkeystorage/src/main.c  ->  ExternalKeyStorage/src/main.c
vitis-externalkeystorage/src/main.h  ->  ExternalKeyStorage/src/main.h
```

Keep the rest of the XAPP1333 sources (`puf_user_data.*`, `platform.*`, the
`xilskey`/`xilsecure`/`xilffs` BSP libraries). Rebuild the provisioning
`BOOT.BIN` with the original XAPP1333 **Bootgen** `.bif` flow (the Vitis
"Create Boot Image" wizard cannot emit a black-key boot image).

The application presents this console menu over the PS UART (115200 baud):

```text
(1) Encrypt key                       # PUF-wrap a user key into a black-key blob on the SD card
(2) Decrypt key                       # PUF-unwrap and verify a stored blob (GCM tag + eFUSE ID)
(pufboot) Continue to PetaLinux boot  # switch boot images and reset into Linux
```

When `pufboot` is entered, the app renames files on the FAT boot partition and
triggers a ZynqMP soft reset:

```text
BOOT.BIN  -> PROV.BIN     # current provisioning image set aside
LINUX.BIN -> BOOT.BIN     # PetaLinux image becomes the next boot image
```

After reset the BootROM loads the new `BOOT.BIN` (PetaLinux).

---

## Part 2 — PetaLinux key-import service

Copy the recipe into your PetaLinux project:

```text
petalinux/recipes-apps/puf-key-import
  ->  <plnx-proj>/project-spec/meta-user/recipes-apps/puf-key-import
```

Register it in `project-spec/meta-user/conf/user-rootfsconfig`:

```text
CONFIG_puf-key-import
```

Enable it in the rootfs config (`petalinux-config -c rootfs`, or directly in
`project-spec/configs/rootfs_config`):

```text
CONFIG_puf-key-import=y
```

Build:

```sh
petalinux-build
```

The recipe installs a systemd one-shot service that, at boot, mounts the FAT
boot partition read-only and copies the PUF-sealed key into the rootfs:

```text
/run/media/mmcblk0p1/Key1.key  (or key1.key)
  ->  /var/lib/puf/Key1.key        # service-owned, 0600
  ->  /home/petalinux/Key1.key     # convenience copy for SSH/SCP retrieval
```

Paths and names are overridable via environment variables in the service
(`PUF_BOOT_DEV`, `PUF_KEY_NAME`, `PUF_KEY_DEST_DIR`, …) — see
[`puf-key-import`](petalinux/recipes-apps/puf-key-import/files/puf-key-import).

---

## SD card layout

The FAT boot partition initially contains:

```text
BOOT.BIN    # XAPP1333 provisioning image, rebuilt with this repo's main.c/main.h
LINUX.BIN   # PetaLinux BOOT.BIN, renamed to LINUX.BIN
image.ub
boot.scr
```

Populate the ext4 root partition with the PetaLinux rootfs:

```sh
cd /media/$USER/rootfs
sudo rm -rf ./*
sudo tar xvf /path/to/<plnx-proj>/images/linux/rootfs.tar.gz -C .
sync
```

The standalone `externalkeystorage.elf` is **not** needed on the SD card for the
final flow — it is already inside the provisioning `BOOT.BIN`.

---

## End-to-end flow

1. Power on. The BootROM loads the provisioning `BOOT.BIN`.
2. The PUF menu appears on the UART.
3. Select **(1) Encrypt key**; provide a fresh 96-bit IV, an 8-bit key ID, the
   256-bit AES key, and an output file name (`Key1.key`). The app PUF-wraps it
   into a black-key blob on the SD card.
4. Type `pufboot`. The app switches the boot images and soft-resets.
5. The BootROM loads PetaLinux `BOOT.BIN`.
6. PetaLinux boots; `puf-key-import.service` imports the sealed key into the
   rootfs.

### Verify on PetaLinux

```sh
systemctl status puf-key-import
ls -l /var/lib/puf/Key1.key /home/petalinux/Key1.key
scp petalinux@<board-ip>:/home/petalinux/Key1.key .
```

### Return to provisioning mode

On the FAT boot partition, reverse the rename and reboot:

```text
BOOT.BIN -> LINUX.BIN
PROV.BIN -> BOOT.BIN
```

---

## How this maps to the paper

- **CSU / PUF KEK** — the on-die ring-oscillator PUF regenerates the 256-bit KEK
  from eFUSE helper data (`chash`/`aux`); the KEK is bound to the AES-GCM engine
  and never visible to the PS (paper Sec. IV-B; XAPP1333 Fig. 1–2).
- **Black key** — `(1) Encrypt key` produces the AES-256-GCM record
  `(ver, keyId, nonce, ciphertext, tag)`; `(2) Decrypt key` verifies the GMAC
  tag and checks the key ID against the user eFUSEs for revocation.
- **Build-system implications** — manual Bootgen `.bif`, eFUSE `RSA_ENABLE`, and
  JTAG/CSU re-enable under secure boot are discussed in paper Sec. V-A; the
  register sequence is implemented in `csu_jtag_debug_unlock()`.
- **Measured cost** — ≈3.0 ms one-time KEK regeneration and ≈13.5/14.3 µs per
  16-byte AES-GCM encrypt/decrypt block on the CSU.

---

## References

- AMD **XAPP1333**, *External Secure Storage Using the PUF.* (reference design)
- AMD **XAPP1323**, *Developing Tamper-Resistant Designs with Zynq UltraScale+
  Devices.* (JTAG/CSU tamper protections and re-enable)
- AMD **XAPP1319**, *Programming BBRAM and eFUSEs.*
- AMD **UG1209**, *Using the PUF in the Zynq UltraScale+ MPSoC: Embedded Design
  Tutorial.*
- AMD **UG1085**, *Zynq UltraScale+ Device Technical Reference Manual.* (CSU
  register map)

---

## License

- `vitis-externalkeystorage/src/main.c` and `main.h` are derived from the
  XAPP1333 standalone example and retain the original AMD/Xilinx permissive
  copyright notice in the source.
- The `puf-key-import` PetaLinux recipe and scripts are provided under the **MIT**
  license, matching the recipe metadata.

If you use this work, please cite the paper above.
