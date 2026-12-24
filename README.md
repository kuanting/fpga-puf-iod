# IoD-FPGA-PUF: Reaching the Zynq UltraScale+ On-Chip PUF from PetaLinux

Open-source code for the paper
**"A Full-Stack Secure Internet-of-Drones System for BVLoS Flight: FPGA-Based
PUF-Protected Identity and Zero-Trust Cloud Authorization."**

This repository releases the **hardware-access layer** of our PUF-anchored
Internet-of-Drones (IoD) design: the boot-time and Linux-side glue that lets a
running **PetaLinux** system obtain a key sealed by the **on-chip Physical
Unclonable Function (PUF)** of an AMD Zynq UltraScale+ MPSoC. The authenticated
key-exchange (AKE) protocol that uses this key is released in the
[LiteZero](https://github.com/kuanting/litezero) repository.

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
PetaLinux use the on-chip PUF as the root of trust for its long-term identity,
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

The result: the only silicon that can produce the KEK, and therefore unwrap the
black key, is the exact die that registered it, yet the unwrapped material is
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
- The zero-trust AKE protocol (ECDH/ECDSA, cloud authorization tokens, MAVLink
  command gating). It is public in the
  [LiteZero](https://github.com/kuanting/litezero) repository.
- Generated boot images, private keys, eFUSE/PUF helper data, and complete
  PetaLinux build outputs.

---

## Prerequisites

| Item | Requirement |
| --- | --- |
| Board | ZCU102 (used in the paper) or another Zynq UltraScale+ MPSoC board |
| Tools | AMD Vitis + PetaLinux 2022.2 (matched versions) |
| Reference design | A working **XAPP1333** `ExternalKeyStorage` project (PUF registration + black-key boot) |
| Provisioning | PUF registered into eFUSE and `RSA_ENABLE` programmed per XAPP1333 (irreversible; read the warnings) |
| Boot/rootfs | SD boot, FAT boot partition (`mmcblk0p1`) + ext4 rootfs (`mmcblk0p2`, e.g. `root=/dev/mmcblk0p2`) |

> ⚠️ **eFUSE programming is irreversible.** Burning the PUF helper data and
> `RSA_ENABLE` permanently changes the device and disables some non-secure debug
> features. Follow XAPP1333 / XAPP1319 exactly and validate on a sacrificial
> board first.

---

## Secure-boot build steps (Vitis, Bootgen, eFUSE)

This section documents the three build-flow changes described in Sec. VI-A of
the paper and Sec. S-I of its supplementary material. Private keys, helper data
and generated images are not in this repository; the files below show their
structure with placeholders.

### Step 1: keys and the PPK hash (Bootgen)

Generate the RSA primary and secondary key pairs and the SHA-3 hash of the
primary public key (PPK), which is later burned into eFUSE.

```text
// generate_pem.bif
keys:
{
  [pskfile] psk0.pem
  [sskfile] ssk0.pem
}
```

```sh
bootgen -arch zynqmp -generate_keys auth pem -image generate_pem.bif
bootgen -arch zynqmp -image generate_hash_ppk.bif -efuseppkbits sha3.txt
```

### Step 2: PUF registration and eFUSE programming (Vitis, XilSKey)

Both steps run as bare-metal applications built in Vitis from the XilSKey
library examples that XAPP1333 uses.

PUF registration (`xilskey_puf_registration.h`): registers the PUF, programs the
helper data (`chash`, `aux`, syndrome) into eFUSE, and produces the black key
and its IV for the red AES key supplied in `XSK_PUF_AES_KEY`.

```c
#define XSK_PUF_INFO_ON_UART        TRUE
#define XSK_PUF_PROGRAM_EFUSE       TRUE
#define XSK_PUF_REG_MODE            XSK_PUF_MODE4K
#define XSK_PUF_AES_KEY             "<64 hex digits: red AES key>"
#define XSK_PUF_BLACK_KEY_IV        "<24 hex digits: IV>"
#define XSK_PUF_PROGRAM_SECUREBITS  <TRUE or FALSE>
#define XSK_PUF_REGISTER_DISABLE    <TRUE or FALSE>   /* TRUE forbids any later registration */
```

RSA authentication (`xilskey_efuseps_zynqmp_input.h`): programs the PPK hash
and `RSA_ENABLE`. Per XAPP1333, the device-unique PUF key can encrypt and
decrypt user data only after `RSA_ENABLE` is programmed; from then on every
boot image must be signed.

```c
#define XSK_EFUSEPS_WRITE_PPK0_HASH  TRUE
#define XSK_EFUSEPS_PPK0_IS_SHA3     TRUE
#define XSK_EFUSEPS_PPK0_HASH        "<96 hex digits from sha3.txt>"
#define XSK_EFUSEPS_RSA_ENABLE       TRUE
```

### Step 3: the black-key boot image (Bootgen, written by hand)

The Vitis *Create Boot Image* wizard cannot describe a black-key boot image, so
the `.bif` is written manually and passed to Bootgen. The black key is stored
in eFUSE and its IV is carried in the boot header. This is the `.bif` of the
PetaLinux image on the ZCU102 (PetaLinux 2022.2, ZCU102 BSP), with the paths
reduced to file names:

```text
//arch = zynqmp; split = false; format = BIN; key_part_name = zu9eg
// secure_boot.bif
the_ROM_image:
{
  [pskfile] psk0.pem
  [sskfile] ssk0.pem
  [auth_params] spk_id = 0; ppk_select = 0
  [keysrc_encryption] efuse_blk_key
  [bh_key_iv] puf_iv.txt
  [fsbl_config] puf4kmode, shutter=0x0100005E

  [bootloader, destination_cpu = a53-0, encryption = aes, authentication = rsa,
   aeskeyfile = fsbl_keys.nky] fsbl_a53.elf
  [destination_cpu = pmu] pmufw.elf
  [destination_device = pl] project_1.bit
  [destination_cpu = a53-0, exception_level = el-3, trustzone] bl31.elf
  [destination_cpu = a53-0, exception_level = el-2, authentication = rsa] u-boot-dtb.elf
  [load = 0x1000000, destination_cpu = a53-0] image.ub
}
```

```sh
bootgen -p zcu9eg -arch zynqmp -image secure_boot.bif -w -o BOOT.bin -encryption_dump
```

`fsbl_a53.elf` comes from a Vitis platform project built from the `.xsa` of the
BSP; `pmufw.elf`, `bl31.elf`, `u-boot-dtb.elf` and `image.ub` are in
`images/linux` after `petalinux-build`. On the SD card this image is the
`LINUX.BIN` of Part 3. The provisioning image is built with the same header
lines and the `ExternalKeyStorage` application as its application partition.

### Step 4: debugging under secure boot

With `RSA_ENABLE` programmed, JTAG boot mode is permanently disabled, and the
JTAG debug interface is locked by the default secure-boot policy. Authenticated
software may re-open it. The register sequence is `csu_jtag_debug_unlock()` in
[`main.c`](vitis-externalkeystorage/src/main.c); it runs first in `main()`.

### Step 5: CSU access from PetaLinux (PMU firmware)

By default the PMU firmware refuses register access from Linux to the CSU. The
PetaLinux image therefore uses a PMU firmware built with the secure-access
option and a patched access table (`pm_mmio_access.c` of
[embeddedsw](https://github.com/Xilinx/embeddedsw), commit `5330a64c8e`):

```text
# project-spec/meta-user/recipes-bsp/embeddedsw/pmu-firmware_%.bbappend
YAML_COMPILER_FLAGS:append = " -DSECURE_ACCESS_VAL=1"
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append = " file://0001-Added-2-regs-for-access.patch"
```

```sh
petalinux-build -c pmufw -x clean
petalinux-build -c pmufw
```

---

## Part 1: Bare-metal provisioning application (Vitis)

1. Copy the two source files into your XAPP1333 `ExternalKeyStorage` application, replacing the stock demo `main`:

    ```text
    vitis-externalkeystorage/src/main.c  ->  ExternalKeyStorage/src/main.c
    vitis-externalkeystorage/src/main.h  ->  ExternalKeyStorage/src/main.h
    ```

2. Keep the rest of the XAPP1333 sources (`puf_user_data.*`, `platform.*`, and the
`xilskey`/`xilsecure`/`xilffs` BSP libraries). Rebuild the provisioning
`BOOT.BIN` with the `.bif` of Step 3 above, because it carries the required
secure-boot, authentication, encryption, and PUF-related attributes.

---

## Part 2: PetaLinux key-import service

1. Copy the recipe into your PetaLinux project:

    ```text
    petalinux/recipes-apps/puf-key-import
    ->  <plnx-proj>/project-spec/meta-user/recipes-apps/puf-key-import
    ```

2. Register it in `project-spec/meta-user/conf/user-rootfsconfig`:

    ```text
    CONFIG_puf-key-import
    ```

3. Enable it in the rootfs config (`petalinux-config -c rootfs`, or directly in
`project-spec/configs/rootfs_config`):

    ```text
    CONFIG_puf-key-import=y
    ```

4. Build:

    ```sh
    petalinux-build
    ```

The recipe installs a systemd one-shot service that, at boot, uses the existing FAT boot-partition mount if present, or mounts it read-only if needed, then copies the PUF-sealed key into the rootfs:

```text
/run/media/mmcblk0p1/Key1.key  (or key1.key)
  ->  /var/lib/puf/Key1.key        # service-owned, 0600
  ->  /home/petalinux/Key1.key     # convenience copy for SSH/SCP retrieval
```

Paths and names are overridable via environment variables in the service
(`PUF_BOOT_DEV`, `PUF_KEY_NAME`, `PUF_KEY_DEST_DIR`, …); see
[`puf-key-import`](petalinux/recipes-apps/puf-key-import/files/puf-key-import).

---

## Part 3: SD card layout and rootfs update

Populate the ext4 root partition with the PetaLinux rootfs:

```sh
cd /media/$USER/rootfs
sudo rm -rf ./*
sudo cp  /path/to/<plnx-proj>/images/linux/rootfs.tar.gz .
sudo tar xvf rootfs.tar.gz -C .
sync
```

The FAT boot partition initially contains:

```text
BOOT.BIN    # XAPP1333 provisioning image, rebuilt with this repo's main.c/main.h
LINUX.BIN   # PetaLinux BOOT.BIN, renamed to LINUX.BIN
image.ub
boot.scr
```

---

## Part 4: End-to-end flow

1. Power on. The BootROM loads the provisioning `BOOT.BIN`.
2. The PUF menu appears on the UART.

    ```text
    (1) Encrypt key                       # PUF-wrap a user key into a black-key blob on the SD card
    (2) Decrypt key                       # PUF-unwrap and verify a stored blob (GCM tag + eFUSE ID)
    (pufboot) Continue to PetaLinux boot  # switch boot images and reset into Linux
    ```

3. Select **(1) Encrypt key**; provide a fresh 96-bit IV, an 8-bit key ID, the 256-bit AES key, and an output file name (`Key1.key`). The app PUF-wraps it into a black-key blob on the SD card.
4. Type `pufboot`. The app renames files on the FAT boot partition and triggers a ZynqMP soft reset:

    ```text
    BOOT.BIN  -> PROV.BIN     # current provisioning image set aside
    LINUX.BIN -> BOOT.BIN     # PetaLinux image becomes the next boot image
    ```

5. The BootROM loads PetaLinux `BOOT.BIN`.
6. PetaLinux boots; `puf-key-import.service` imports the sealed key into the rootfs.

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

- **CSU / PUF KEK**: the on-die ring-oscillator PUF regenerates the 256-bit KEK
  from eFUSE helper data (`chash`/`aux`); the KEK is bound to the AES-GCM engine
  and never visible to the PS (paper Sec. IV-B; XAPP1333 Fig. 1–2).
- **Black key**: `(1) Encrypt key` produces the AES-256-GCM record
  `(IV, encrypted(key ID || AES key || padding), GCM tag)`; `(2) Decrypt key` verifies the GMAC
  tag and checks the key ID against the user eFUSEs for revocation.
- **Build-system implications**: the manual Bootgen `.bif`, eFUSE `RSA_ENABLE`,
  and JTAG/CSU re-enable under secure boot are summarized in paper Sec. VI-A and
  described in Sec. S-I of the supplementary material; the steps are in
  *Secure-boot build steps* above, and the register sequence is implemented in
  `csu_jtag_debug_unlock()`.
- **Measured cost**: about 3.0 ms KEK regeneration and about 13.5/14.3 µs per
  16-byte AES-GCM encrypt/decrypt block on the CSU (paper Sec. VI-B;
  supplementary Table S1).

---

## References

- AMD **XAPP1333**, *External Secure Storage Using the PUF.* (reference design)
- AMD **XAPP1323**, *Developing Tamper-Resistant Designs with Zynq UltraScale+
  Devices.* (JTAG/CSU tamper protections and re-enable)
- AMD **XAPP1319**, *Programming BBRAM and eFUSEs.*
- AMD **UG1283**, *Bootgen User Guide.* (`.bif` attributes)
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
