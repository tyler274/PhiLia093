# Setup PhiLia093 for Debian with Secure Boot

## Prerequisites

- Modern Debian release: tested on Debian 13 ARM64
- EFI System Partition mounted on `/boot/efi` (the default)
- You will need the following packages installed: `openssl`, `shim-signed`, `mokutil`, `sbsigntool`

## Step 1: Generate and Install Secure Boot Key

```bash
# Create a directory to store the Secure Boot MOK key and certificates.
$ mkdir -p /etc/philia093/secure-boot
# Change to the created directory.
$ cd /etc/philia093/secure-boot
# Generate a MOK key and certificate.
$ openssl req \
    -newkey rsa:4096 -nodes -keyout mok.key \
    -new -x509 -sha256 -days 3650 -subj '/CN=PhiLia093 Secure Boot/' \
    -out mok.crt
# Generate a DER encoded certificate for enrollment.
$ openssl x509 -outform DER -in mok.crt -out mok.cer
# Import the certificate into the Secure Boot environment.
# This will ask you to make a password that will be used during enrollment.
$ mokutil --import mok.cer
# Reboot your machine.
# During boot, MOK enrollment should appear. If it doesn't, ensure you are booting into the shim.
# Press any key to begin MOK management. Select "Enroll MOK".
# Select "View key 0", and ensure the subject says "CN=PhiLia093 Secure Boot".
# If the subject does not match, something has gone wrong with MOK enrollment.
# Press Enter to continue, then select the "Continue" option.
# When it asks to enroll the key, select the "Yes" option.
# Enter the password that you created during the mokutil --import step.
# Select "Reboot" to boot back into your Operating System.
```

## Step 2: Prepare the Secure Boot Environment

```bash
# Create a directory for PhiLia093 EFI artifacts.
$ mkdir -p /boot/efi/EFI/philia093

# For x86_64, copy the following artifacts to the PhiLia093 EFI directory.
$ cp /usr/lib/shim/shimx64.efi.signed /boot/efi/EFI/philia093/shimx64.efi
$ cp /usr/lib/shim/mmx64.efi.signed /boot/efi/EFI/philia093/mmx64.efi
$ cp /usr/lib/shim/fbx64.efi.signed /boot/efi/EFI/philia093/fbx64.efi

# For aarch64, copy the following artifacts to the PhiLia093 EFI directory.
$ cp /usr/lib/shim/shimaa64.efi.signed /boot/efi/EFI/philia093/shimaa64.efi
$ cp /usr/lib/shim/mmaa64.efi.signed /boot/efi/EFI/philia093/mmaa64.efi
$ cp /usr/lib/shim/fbaa64.efi.signed /boot/efi/EFI/philia093/fbaa64.efi
```

## Step 3: Install Unsigned PhiLia093

Download the latest philia093.efi release from the [GitHub releases page](https://github.com/tyler274/PhiLia093/releases).
For x86_64 systems, download the `philia093-x86_64.efi` file, and for ARM64 systems, download the `philia093-aarch64.efi` file.
Copy the downloaded file to `/boot/efi/EFI/philia093/philia093.unsigned.efi` on your EFI System Partition.

## Step 4: Sign PhiLia093 for Secure Boot

```bash
# For x86_64, sign the unsigned PhiLia093 artifact and name it grubx64.efi which is what the shim will call.
$ sbsign \
    --key /etc/philia093/secure-boot/mok.key \
    --cert /etc/philia093/secure-boot/mok.crt \
    --output /boot/efi/EFI/philia093/grubx64.efi \
    /boot/efi/EFI/philia093/philia093.unsigned.efi

# For aarch64, sign the unsigned PhiLia093 artifact and name it grubaa64.efi which is what the shim will call.
$ sbsign \
    --key /etc/philia093/secure-boot/mok.key \
    --cert /etc/philia093/secure-boot/mok.crt \
    --output /boot/efi/EFI/philia093/grubaa64.efi \
    /boot/efi/EFI/philia093/philia093.unsigned.efi
```

## Step 5: Install and Sign EFI Drivers

You will need a filesystem EFI driver if `/boot` is not FAT32 or ExFAT.
If `/boot` is FAT32 or ExFAT, you can skip this step.

Most Debian systems use an ext4 filesystem for `/boot`.
You can download an EFI filesystem driver from [EfiFs releases](https://github.com/pbatard/EfiFs/releases).
For ext4, download the `ext2` file for your platform. It should work for ext4 filesystems too.

If you have an EFI driver, copy the driver to `/boot/efi/EFI/philia093/DRIVER_NAME.unsigned.efi` for signing.

For example, the `ext4` driver, copy the `ext4.efi` file to `/boot/efi/EFI/philia093/ext4.unsigned.efi`.

Then sign the driver with the PhiLia093 Secure Boot key:

```bash
# Sign the ext4 driver at ext4.unsigned.efi, placing it at ext4.efi, which will be used in the configuration.
$ sbsign \
    --key /etc/philia093/secure-boot/mok.key \
    --cert /etc/philia093/secure-boot/mok.crt \
    --output /boot/efi/EFI/philia093/ext4.efi \
    /boot/efi/EFI/philia093/ext4.unsigned.efi
```

## Step 6: Create PhiLia093 Configuration

Write the following to the file `/boot/efi/philia093.toml`:

```toml
# philia093 configuration: version 1
version = 1

# global values.
[values]
# your linux kernel command line.
linux-options = "root=UUID=MY_ROOT_UUID"

# load an ext4 EFI driver.
# skip this if you do not have a filesystem driver.
# if your filesystem driver is not named ext4, change accordingly.
[drivers.ext4]
path = "\\EFI\\philia093\\ext4.efi"

# global options.
[options]
# enable autoconfiguration by detecting installed kernels
# generating boot entries for them.
autoconfigure = true
```

Ensure you add the signed driver paths to the configuration, not the unsigned ones.
If you do not have any drivers, exclude the drivers section entirely.

## Step 7: Configure PhiLia093 Boot Entry

In the following commands, replace /dev/BLOCK_DEVICE with the device that houses your GPT partition table,
and PARTITION_NUMBER with the partition number of the EFI System Partition. For example, if your EFI System Partition is
`/dev/sda1`, the BLOCK_DEVICE would be `/dev/sda` and the PARTITION_NUMBER would be `1`

```bash
# For x86_64, run this command to add PhiLia093 as the default boot entry.
$ efibootmgr -d /dev/BLOCK_DEVICE -p PARTITION_NUMBER -c -L 'PhiLia093' -l '\EFI\philia093\shimx64.efi'

# For aarch64, run this command to add PhiLia093 as the default boot entry.
$ efibootmgr -d /dev/BLOCK_DEVICE -p PARTITION_NUMBER -c -L 'PhiLia093' -l '\EFI\philia093\shimaa64.efi'
```

Reboot your machine and it should boot into PhiLia093.
If PhiLia093 fails to boot, it should boot into the original bootloader.
