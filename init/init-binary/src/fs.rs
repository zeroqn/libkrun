use std::env;
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::os::unix::fs::{self as unix_fs, PermissionsExt};

use anyhow::{Context, bail};
use nix::errno::Errno;
use nix::mount::{self, MsFlags};
use nix::unistd;

/// Mount, treating EBUSY (already mounted) as success.
fn mount_or_busy(
    src: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: MsFlags,
) -> anyhow::Result<()> {
    match mount::mount(src, target, fstype, flags, None::<&str>) {
        Ok(()) => Ok(()),
        Err(Errno::EBUSY) => Ok(()),
        Err(e) => Err(e).with_context(|| format!("mount {target}")),
    }
}

pub fn mount_filesystems() -> anyhow::Result<()> {
    let base_flags = MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_RELATIME;
    fs::create_dir_all("/dev").context("create /dev")?;
    fs::create_dir_all("/proc").context("create /proc")?;
    fs::create_dir_all("/sys").context("create /sys")?;

    mount_or_busy(
        Some("devtmpfs"),
        "/dev",
        Some("devtmpfs"),
        MsFlags::MS_RELATIME,
    )?;

    // Best-effort: allow nested virtualization by unprivileged processes.
    match fs::set_permissions("/dev/kvm", Permissions::from_mode(0o666)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => eprintln!("chmod(/dev/kvm): {e}"),
        _ => {}
    }

    mount_or_busy(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NODEV | base_flags,
    )?;

    mount_or_busy(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        MsFlags::MS_NODEV | base_flags,
    )?;

    mount_or_busy(
        Some("cgroup2"),
        "/sys/fs/cgroup",
        Some("cgroup2"),
        MsFlags::MS_NODEV | base_flags,
    )?;

    fs::create_dir_all("/dev/pts").context("create /dev/pts")?;
    fs::create_dir_all("/dev/shm").context("create /dev/shm")?;

    mount_or_busy(Some("devpts"), "/dev/pts", Some("devpts"), base_flags)?;
    mount_or_busy(Some("tmpfs"), "/dev/shm", Some("tmpfs"), base_flags)?;

    // Best-effort; may already exist.
    let _ = unix_fs::symlink("/proc/self/fd", "/dev/fd");

    Ok(())
}

/// Returns true if path is listed as a mount point in /proc/mounts.
///
/// Uses /proc/mounts instead of stat() because Podman arranges tmpfs
/// auto-mounts that would be triggered by a stat call.
pub fn is_mount_point(path: &str) -> bool {
    let Ok(f) = File::open("/proc/mounts") else {
        return false;
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let mut parts = line.split_whitespace();
        let _ = parts.next(); // device
        if parts.next() == Some(path) {
            return true;
        }
    }
    false
}

pub fn mount_tmpfs(path: &str) -> anyhow::Result<()> {
    mount::mount(
        Some("tmpfs"),
        path,
        Some("tmpfs"),
        MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_RELATIME,
        None::<&str>,
    )
    .with_context(|| format!("mount tmpfs at {path}"))
}

/// Mount /dev/vda as ext4, then pivot root into it.
#[cfg(any(feature = "amd-sev", feature = "tdx"))]
pub fn mount_tee_block_device() -> anyhow::Result<()> {
    fs::create_dir_all("/tmp/vda").context("create /tmp/vda")?;

    mount_or_busy(
        Some("/dev/vda"),
        "/tmp/vda",
        Some("ext4"),
        MsFlags::MS_RELATIME,
    )?;
    unistd::chdir("/tmp/vda").context("chdir /tmp/vda")?;

    mount_or_busy(Some("."), "/", None::<&str>, MsFlags::MS_MOVE)?;
    unistd::chroot(".").context("chroot .")
}

/// Mount source onto target, trying each non-virtual filesystem listed in
/// /proc/filesystems when fstype is None.
pub fn try_mount(
    source: &str,
    target: &str,
    fstype: Option<&str>,
    flags: MsFlags,
    data: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(fs) = fstype {
        return mount::mount(Some(source), target, Some(fs), flags, data)
            .with_context(|| format!("mount {source} -> {target} as {fs}"));
    }

    let f = File::open("/proc/filesystems").context("open /proc/filesystems")?;
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        if line.starts_with("nodev") {
            continue;
        }
        let fs = line.trim();
        if mount::mount(Some(source), target, Some(fs), flags, data).is_ok() {
            return Ok(());
        }
    }
    bail!("no supported filesystem found for {source}")
}

/// Compose the block root as a read-only lower with a tmpfs upper, then pivot
/// into the overlay.
///
/// The lower, the tmpfs and the overlay all live in the bootstrap root, which
/// the move below shadows: after `MS_MOVE /newroot /` and the chroot they are
/// unreachable, and the overlay holds its own references to them.
fn mount_root_overlay(
    device: &str,
    fstype: Option<&str>,
    options: Option<&str>,
    upper_mib: u64,
) -> anyhow::Result<()> {
    for dir in ["/lower", "/upper", "/newroot"] {
        fs::create_dir_all(dir).with_context(|| format!("create {dir}"))?;
    }

    // The image is the lower and must never accept a write: the flag, not only
    // the caller's option string, is what makes it read-only.
    try_mount(
        device,
        "/lower",
        fstype,
        MsFlags::MS_RDONLY | MsFlags::MS_NODEV,
        options,
    )
    .context("mount the block root read-only as the overlay lower")?;

    // A btrfs image whose tree holds neither a store nor a bin directory cannot
    // be anyone's root: it mounts, so the mount error never appears, and the boot
    // then dies somewhere further on with a message naming neither the image nor
    // the reason (arms `refusals`, notes/11).
    let has_tree = Path::new("/lower/bin").exists() || Path::new("/lower/nix").exists();
    if !has_tree {
        bail!("the root image has no /bin and no /nix, so it cannot be a guest root");
    }

    let upper_opts = format!("mode=0755,size={upper_mib}M");
    mount::mount(
        Some("tmpfs"),
        "/upper",
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(upper_opts.as_str()),
    )
    .context("mount the tmpfs that carries the overlay's upper and work")?;

    fs::create_dir_all("/upper/upper").context("create /upper/upper")?;
    fs::create_dir_all("/upper/work").context("create /upper/work")?;

    // `redirect_dir=on` because a task renames directories that live in the
    // lower (a package manager moving a tree, a build's `mv`); without it the
    // rename fails EXDEV. `index=off` is left at the default: an index costs
    // upper space for a feature a disposable root does not need.
    let data = "lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work,redirect_dir=on";
    mount::mount(
        Some("overlay"),
        "/newroot",
        Some("overlay"),
        MsFlags::empty(),
        Some(data),
    )
    .context("compose the root overlay")?;

    // The farm's `/bin`, `/lib` and friends are symlinks into `/nix/store`, so a
    // guest pivoted into the image cannot run anything until the store is
    // reachable. The bootstrap root is where the host's store arrived, so keep it
    // visible inside the new root and bind its `/nix` into place: this is the
    // rendezvous in miniature, and the general form (a subdirectory per host
    // path, mounted by the guest init) is the design in
    // docs/wayfinder/guest-root-on-blk.
    let host_root = "/newroot/cang-share";
    fs::create_dir_all(host_root).context("create the rendezvous mountpoint")?;
    mount::mount(
        Some("/"),
        host_root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .context("bind the bootstrap root into the new root as the rendezvous")?;

    unistd::chdir("/newroot").context("chdir /newroot")?;

    mount::mount(Some("."), "/", None::<&str>, MsFlags::MS_MOVE, None::<&str>)
        .context("pivot root MS_MOVE")?;

    unistd::chroot(".").context("chroot after overlay pivot")?;

    // Re-mount standard filesystems now that we're in the new root.
    mount_filesystems()?;

    // The guest paths this launch still serves through the share: everything the
    // launch plan needed to see from the host, plus the store the farm's symlinks
    // resolve to. Each target is created on the upper first, then bound from the
    // rendezvous, so an empty target can never look like a mounted one - the
    // mount either succeeds or the boot fails.
    let mut targets: Vec<String> = vec!["/nix".to_owned()];
    if let Ok(list) = env::var("KRUN_BLOCK_ROOT_BIND") {
        for target in list.split(',') {
            let target = target.trim();
            if target.starts_with('/') && !targets.iter().any(|known| known == target) {
                targets.push(target.to_owned());
            }
        }
    }
    for target in &targets {
        let source = format!("/cang-share{target}");
        if !Path::new(&source).exists() {
            bail!("the launch asked for {target} but the share has no {source}");
        }
        fs::create_dir_all(target).with_context(|| format!("create {target} on the upper"))?;
        mount::mount(
            Some(source.as_str()),
            target.as_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .with_context(|| format!("bind the rendezvous {source} to {target}"))?;
    }

    Ok(())
}
/// Handle KRUN_BLOCK_ROOT_DEVICE: mount the block device at /newroot,
/// ask the virtiofs device to remove the temporary root, then pivot.
pub fn mount_block_root_device() -> anyhow::Result<()> {
    let Some(krun_root) = env::var_os("KRUN_BLOCK_ROOT_DEVICE") else {
        return Ok(());
    };
    let krun_root = krun_root.to_string_lossy().into_owned();

    let fstype = env::var("KRUN_BLOCK_ROOT_FSTYPE").ok();
    let options = env::var("KRUN_BLOCK_ROOT_OPTIONS").ok();

    // An upper size turns the block root into the *lower* of an overlay whose
    // writable layer is a tmpfs of that many MiB: a task's writes never reach
    // the image, and they die with the guest. The overlay has to be composed
    // before the move, and its upper and work directories have to be two
    // directories of ONE tmpfs mount (overlayfs refuses otherwise).
    if let Some(upper_mib) = env::var("KRUN_BLOCK_ROOT_UPPER_MIB")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
    {
        return mount_root_overlay(&krun_root, fstype.as_deref(), options.as_deref(), upper_mib);
    }

    fs::create_dir_all("/newroot").context("create /newroot")?;

    try_mount(
        &krun_root,
        "/newroot",
        fstype.as_deref(),
        MsFlags::empty(),
        options.as_deref(),
    )?;

    unistd::chdir("/newroot").context("chdir /newroot")?;

    mount::mount(Some("."), "/", None::<&str>, MsFlags::MS_MOVE, None::<&str>)
        .context("pivot root MS_MOVE")?;

    unistd::chroot(".").context("chroot after block root pivot")?;

    // Re-mount standard filesystems now that we're in the new root.
    mount_filesystems()?;

    Ok(())
}

pub fn mount_shared_root() -> anyhow::Result<()> {
    mount::mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_SHARED,
        None::<&str>,
    )
    .context("set MS_SHARED on root mount")
}
