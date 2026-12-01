# ubuntu-deadman-switch

A dead man's switch for Ubuntu. If you don't check in within 24 hours (you can change this), it encrypts the folders you chose. It can also delete the originals and lock the screen.

It works like `evsgdcrtl/ubuntu-deadman` (normal password, panic password, 24 h timer), with these differences:

| | original | this |
|---|---|---|
| When time is up | locks the screen | **encrypts your folders** (GPG), optionally deletes the originals, closes or erases LUKS volumes, locks, powers off |
| Password storage | unsalted SHA-256 | salted scrypt |
| Panic password | writes a "panic" state | looks like a normal check-in, then fires in the background |
| Scheduling | Python loop running forever | systemd timer every 5 min |
| Machine off past the deadline | fires right away | gives a short grace period after boot (default 15 min) |

## How the encryption works

Encryption uses only your GPG **public** key. The private key stays on another device (a laptop, a YubiKey, or a paper backup). Even someone with root on this machine can't decrypt the vault. To get your data back, you need the private key.

Each target becomes `<vault>/<path>-<timestamp>.tar.gpg` (default vault: `/var/lib/deadman/vault`, readable by root only).

## Setup

**1. On the machine that will hold your private key** (not the Ubuntu box), make a key if you don't have one and export the public half:

```bash
gpg --quick-gen-key "Deadman <you@example.com>" default default never
gpg --export --armor you@example.com > deadman.pub
```

Copy `deadman.pub` to the Ubuntu machine. Back up the private key safely. Without it, the encrypted data is gone for good.

**2. On the Ubuntu machine:**

```bash
sudo ./install.sh
```

The installer copies the files, then asks for:
- a **normal** check-in password
- a **panic** password (fires immediately but looks like a successful check-in)
- the path to `deadman.pub`
- the folders/files to protect, e.g. `/home/you/Documents`
- the timeout (default 24 h), warning window and boot grace period
- whether to **delete the plaintext** after encrypting (default: no)
- whether to lock sessions or power off

**3. Test it before you rely on it:**

```bash
sudo deadman test          # encrypts copies, deletes nothing, timer unchanged
```

Copy one of the `-TEST.tar.gpg` files to your private-key machine and check that it opens:

```bash
gpg --decrypt FILE.tar.gpg | tar -tvf -
```

## Daily use

```bash
sudo deadman checkin    # resets the 24 h timer
sudo deadman status     # time left, targets, last result
```

In the last 2 hours you get a `wall` warning at most once an hour.

## Restoring after it fires

On the machine with the private key:

```bash
gpg --decrypt home_you_Documents-20261201T120000Z.tar.gpg | tar -xvf -
```

The archive keeps the folder name, so this recreates `Documents/` in the current directory. Then run `sudo deadman checkin` on the Ubuntu box to re-arm it.

## LUKS (optional)

`sudo deadman configure` lists your LUKS volumes and offers two actions. Both run after the folder encryption.

**Close**: for data disks or partitions, such as an external drive or a separate `/data`. The switch unmounts the volume and kills anything still using it. Then it runs `cryptsetup close`, which removes the key from RAM. Your normal LUKS passphrase still opens it:

```bash
sudo cryptsetup open /dev/sdb1 data && sudo mount /dev/mapper/data /mnt/data
```

Volumes holding `/`, `/usr`, `/boot`, `/etc`, `/var`, `/opt` or the switch's own files can't be closed. Use Erase for those.

**Erase** (destructive): this works on the system disk too. When you enable it, the switch backs up the LUKS header and encrypts the backup with your GPG public key (`/etc/deadman/luks-headers/<UUID>.luksheader.gpg`). When it fires, it runs `cryptsetup luksErase` (every keyslot is wiped) and then forces a power-off, so the volume key is gone from RAM too. After that, **your passphrase alone no longer opens the disk.**

- **Copy the header backup off the machine right away.** A backup that only lives on the erased disk is erased with it.
- If you change your LUKS passphrase, run `sudo deadman configure` again so the backup matches.
- Before erasing, the switch checks the device's UUID, so it won't wipe the wrong disk if device names change.

To restore an erased disk, boot a live USB and put the `.luksheader.gpg` file and your private key on it:

```bash
gpg --decrypt <UUID>.luksheader.gpg > header.img
sudo cryptsetup luksHeaderRestore /dev/nvme0n1p3 --header-backup-file header.img
shred -u header.img
```

Then reboot. Your old passphrase works again.

`sudo deadman test` only reports what it *would* do to LUKS volumes. It never closes or erases anything.

## Files

- `deadman.py` → `/opt/deadman/deadman.py`, plus a `/usr/local/sbin/deadman` symlink
- `deadman.service` + `deadman.timer` → `/etc/systemd/system/`
- `/etc/deadman/config.json` (root-only): password hashes, key fingerprint, targets, options
- `/etc/deadman/gnupg/`: keyring with only your public key
- `/var/lib/deadman/state.json`: last check-in time and status
- Logs: `journalctl -u deadman.service`

Change settings with `sudo deadman configure`. Remove with `sudo ./uninstall.sh` (add `--purge` to also delete config). The encrypted vault is never deleted by the uninstaller.

## Limits, read before trusting it

- **Deleting is not secure erasure.** On SSDs and journaling filesystems, deleted plaintext can often be recovered with forensic tools. That's what LUKS Erase is for. Erasing the keyslots makes the whole disk unreadable at once, no matter what was deleted.
- Someone who already has root before it fires can disable it. It is a switch, not a security boundary.
- Huge folders take time to encrypt. The plaintext of each target is deleted only after its own archive has been written successfully. If `tar` or `gpg` fails, the original stays in place.
- The vault needs enough free disk space for a compressed copy of every target.
- System paths (`/`, `/etc`, `/home`, `/usr`, …) are refused as targets. Use specific folders like `/home/you/Documents`.
