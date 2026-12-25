# Setup PhiLia093 for Linux without Secure Boot

## Prerequisites

- EFI System Partition mounted on a known path
- Linux kernel installed with an optional initramfs
- Linux kernel must support the EFI stub (most distro kernels)

## Step 1: Base Installation

First, identify the path to your EFI System Partition. On most systems, this is `/boot/efi`.

Download the latest philia093.efi release from the [GitHub releases page](https://github.com/tyler274/PhiLia093/releases).
For x86_64 systems, download the `philia093-x86_64.efi` file, and for ARM systems, download the `philia093-aarch64.efi` file.
Copy the downloaded file to `/EFI/BOOT/philia093.efi` on your EFI System Partition.

## Step 2: Copy kernel and optional initramfs

Copy the Linux kernel to `/vmlinuz-philia093` on your EFI System Partition.
If needed, copy the initramfs to `/initramfs-philia093` on your EFI System Partition.

## Step 3: Configure PhiLia093

Write the following file to `/philia093.toml` on your EFI System Partition,
paying attention to place the correct values:

```toml
# philia093 configuration: version 1
version = 1

# add a boot entry for booting linux
# which will run the boot-linux action.
[entries.boot-linux]
title = "Boot Linux"
actions = ["boot-linux"]

# use the chainload action to boot linux via the efi stub.
# the options below are passed to the efi stub as the
# kernel command line. the initrd is loaded using the efi stub
# initrd loader mechanism.
[actions.boot-linux]
chainload.path = "\\vmlinuz-philia093"
chainload.options = ["root=/dev/sda1", "my-kernel-option"]
chainload.linux-initrd = "\\initramfs-philia093"
```

You can specify any kernel command line options you want on the chainload options line.
They will be concatenated by a space and passed to the kernel.

## Step 4: Configure EFI firmware to boot PhiLia093

Since PhiLia093 is still experimental, the following commands will add a boot entry to your EFI firmware for philia093 but
intentionally do not set it as the default boot entry.

To add the entry, please find the disk and partition number of your EFI System Partition and run the following.
For example, if your EFI System Partition is `/dev/nvme0n1p1`, the disk is `/dev/nvme0n1` and the partition
number is `1`:

```bash
$ sudo efibootmgr -d /dev/BLOCK_DEVICE -p PARTITION_NUMBER -C -L 'PhiLia093' -l '\EFI\BOOT\philia093.efi'
```

This will add a new entry to your EFI boot menu called `PhiLia093` that will boot PhiLia093 with your configuration.
Now if you boot into your UEFI firmware, you should see PhiLia093 as an option to boot.
