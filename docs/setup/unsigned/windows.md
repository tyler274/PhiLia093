# Setup PhiLia093 for Windows without Secure Boot

## Prerequisites

- Secure Boot is disabled or configured to allow PhiLia093
- UEFI Windows installation

## Step 1: Base Installation

First, mount the EFI System Partition on your Windows installation:

In an administrator command prompt, run:

```batch
> mountvol X: /s
```

This will mount the EFI System Partition to the drive letter `X:`.

Please note that Windows Explorer will not let you see the drive letter `X:` where the ESP is mounted.
You will need to use the command prompt or PowerShell to access the ESP.
Standard editors can, however, be used to edit files on the ESP.

Download the latest philia093.efi release from the [GitHub releases page](https://github.com/tyler274/PhiLia093/releases).
For x86_64 systems, download the `philia093-x86_64.efi` file, and for ARM systems, download the `philia093-aarch64.efi` file.
Copy the downloaded file to `X:\EFI\BOOT\philia093.efi` on your EFI System Partition.

## Step 2: Configure PhiLia093

Write the following file to `X:\philia093.toml`:

```toml
# philia093 configuration: version 1
version = 1

# global options.
[options]
# enable autoconfiguration to detect Windows.
autoconfigure = true
```

## Step 3: Configure EFI Firmware to boot PhiLia093

It is not trivial to add an EFI boot entry inside Windows.
However, most firmware lets you load arbitrary EFI files from the firmware settings.

You can boot `\EFI\BOOT\philia093.efi` from firmware to boot PhiLia093.
