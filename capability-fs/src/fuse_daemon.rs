// FORGE Capability-FS - FUSE Filesystem Daemon
// Implements the FUSE low-level interface using the `fuser` crate.
// All operations are mediated through the VFS layer and policy engine.

use crate::capability::{CapabilitySigner, Operation};
use crate::policy::PolicyEngine;
use crate::vfs::{FileType, VfsError, VirtualFilesystem, ROOT_INO};
use fuser::{
    FileAttr, FileType as FuserFileType, Filesystem, MountOption, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request,
};
use std::ffi::OsStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info, warn};

/// TTL for attribute caching (short to ensure freshness).
const ATTR_TTL: Duration = Duration::from_secs(1);

/// The FUSE filesystem implementation backed by the capability-controlled VFS.
pub struct ForgeFuseFs {
    /// The virtual filesystem.
    vfs: Arc<VirtualFilesystem>,
    /// Agent ID for this mount.
    agent_id: String,
}

impl ForgeFuseFs {
    /// Create a new FUSE filesystem for the given agent.
    pub fn new(vfs: Arc<VirtualFilesystem>, agent_id: &str) -> Self {
        Self {
            vfs,
            agent_id: agent_id.to_string(),
        }
    }

    /// Mount the FUSE filesystem at the given path.
    pub fn mount(self, mountpoint: &str) -> anyhow::Result<()> {
        let options = vec![
            MountOption::FSName("forge-capfs".to_string()),
            MountOption::AutoUnmount,
            MountOption::AllowOther,
            MountOption::DefaultPermissions,
        ];

        info!(
            mountpoint = mountpoint,
            agent_id = %self.agent_id,
            "Mounting FORGE capability filesystem"
        );

        fuser::mount2(self, mountpoint, &options)
            .map_err(|e| anyhow::anyhow!("FUSE mount failed: {}", e))?;

        Ok(())
    }

    /// Convert VFS FileType to FUSE FileType.
    fn convert_file_type(ft: FileType) -> FuserFileType {
        match ft {
            FileType::RegularFile => FuserFileType::RegularFile,
            FileType::Directory => FuserFileType::Directory,
            FileType::Symlink => FuserFileType::Symlink,
        }
    }

    /// Convert VFS InodeAttr to FUSE FileAttr.
    fn convert_attr(attr: &crate::vfs::InodeAttr) -> FileAttr {
        FileAttr {
            ino: attr.ino,
            size: attr.size,
            blocks: attr.blocks,
            atime: attr.atime,
            mtime: attr.mtime,
            ctime: attr.ctime,
            crtime: attr.crtime,
            kind: Self::convert_file_type(attr.kind),
            perm: attr.perm,
            nlink: attr.nlink,
            uid: attr.uid,
            gid: attr.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Convert a VfsError to a libc error code for FUSE replies.
    fn vfs_error_to_errno(err: &VfsError) -> i32 {
        err.to_errno()
    }
}

impl Filesystem for ForgeFuseFs {
    fn init(
        &mut self,
        _req: &Request<'_>,
        _config: &mut fuser::KernelConfig,
    ) -> Result<(), libc::c_int> {
        info!(agent_id = %self.agent_id, "FUSE filesystem initialized");
        Ok(())
    }

    fn destroy(&mut self) {
        info!(agent_id = %self.agent_id, "FUSE filesystem destroyed");
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let name_str = match name.to_str() {
            Some(n) => n,
            None => {
                reply.error(libc::EINVAL);
                return;
            }
        };

        debug!(parent = parent, name = name_str, "FUSE lookup");

        match self.vfs.lookup(parent, name_str) {
            Some(ino) => match self.vfs.getattr(ino) {
                Ok(attr) => {
                    let fuse_attr = Self::convert_attr(&attr);
                    reply.entry(&ATTR_TTL, &fuse_attr, 0);
                }
                Err(e) => reply.error(Self::vfs_error_to_errno(&e)),
            },
            None => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        debug!(ino = ino, "FUSE getattr");

        match self.vfs.getattr(ino) {
            Ok(attr) => {
                let fuse_attr = Self::convert_attr(&attr);
                reply.attr(&ATTR_TTL, &fuse_attr);
            }
            Err(e) => reply.error(Self::vfs_error_to_errno(&e)),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        debug!(ino = ino, offset = offset, size = size, "FUSE read");

        match self.vfs.read(ino, offset as u64, size) {
            Ok(data) => reply.data(&data),
            Err(e) => {
                warn!(ino = ino, error = %e, "FUSE read error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        debug!(
            ino = ino,
            offset = offset,
            size = data.len(),
            "FUSE write"
        );

        match self.vfs.write(ino, offset as u64, data) {
            Ok(written) => reply.written(written),
            Err(e) => {
                warn!(ino = ino, error = %e, "FUSE write error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        debug!(ino = ino, offset = offset, "FUSE readdir");

        match self.vfs.readdir(ino) {
            Ok(entries) => {
                for (i, entry) in entries.iter().enumerate().skip(offset as usize) {
                    let ft = Self::convert_file_type(entry.file_type);
                    let buffer_full = reply.add(entry.ino, (i + 1) as i64, ft, &entry.name);
                    if buffer_full {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => {
                warn!(ino = ino, error = %e, "FUSE readdir error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let name_str = match name.to_str() {
            Some(n) => n,
            None => {
                reply.error(libc::EINVAL);
                return;
            }
        };

        debug!(parent = parent, name = name_str, mode = mode, "FUSE create");

        let perm = (mode & 0o7777) as u16;
        match self.vfs.create_file(parent, name_str, perm) {
            Ok(ino) => match self.vfs.getattr(ino) {
                Ok(attr) => {
                    let fuse_attr = Self::convert_attr(&attr);
                    reply.created(&ATTR_TTL, &fuse_attr, 0, 0, 0);
                }
                Err(e) => reply.error(Self::vfs_error_to_errno(&e)),
            },
            Err(e) => {
                warn!(parent = parent, name = name_str, error = %e, "FUSE create error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let name_str = match name.to_str() {
            Some(n) => n,
            None => {
                reply.error(libc::EINVAL);
                return;
            }
        };

        debug!(parent = parent, name = name_str, "FUSE mkdir");

        let perm = (mode & 0o7777) as u16;
        match self.vfs.mkdir(parent, name_str, perm) {
            Ok(ino) => match self.vfs.getattr(ino) {
                Ok(attr) => {
                    let fuse_attr = Self::convert_attr(&attr);
                    reply.entry(&ATTR_TTL, &fuse_attr, 0);
                }
                Err(e) => reply.error(Self::vfs_error_to_errno(&e)),
            },
            Err(e) => {
                warn!(parent = parent, name = name_str, error = %e, "FUSE mkdir error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let name_str = match name.to_str() {
            Some(n) => n,
            None => {
                reply.error(libc::EINVAL);
                return;
            }
        };

        debug!(parent = parent, name = name_str, "FUSE unlink");

        match self.vfs.unlink(parent, name_str) {
            Ok(()) => reply.ok(),
            Err(e) => {
                warn!(parent = parent, name = name_str, error = %e, "FUSE unlink error");
                reply.error(Self::vfs_error_to_errno(&e));
            }
        }
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        debug!(ino = ino, "FUSE open");
        // We don't track file handles; VFS handles access per-operation
        reply.opened(0, 0);
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        debug!(ino = ino, "FUSE opendir");
        reply.opened(0, 0);
    }
}

/// Start the FUSE daemon with the given configuration.
pub fn start_fuse_daemon(
    mountpoint: &str,
    agent_id: &str,
    signing_key: &[u8],
) -> anyhow::Result<()> {
    let signer = Arc::new(CapabilitySigner::new(signing_key));
    let policy = Arc::new(PolicyEngine::new(signer));
    let vfs = Arc::new(VirtualFilesystem::new(agent_id, policy));

    let fs = ForgeFuseFs::new(vfs, agent_id);
    fs.mount(mountpoint)?;

    Ok(())
}
