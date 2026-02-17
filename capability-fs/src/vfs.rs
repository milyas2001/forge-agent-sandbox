// FORGE Capability-FS - Virtual Filesystem Layer
// Manages virtual filesystem state: inodes, directory entries, file content.
// All access is mediated by the policy engine through capability tokens.

use crate::capability::Operation;
use crate::policy::PolicyEngine;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use tracing::{debug, warn};

/// Inode number type.
pub type Ino = u64;

/// Reserved inode for the root directory.
pub const ROOT_INO: Ino = 1;

/// File type enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    RegularFile,
    Directory,
    Symlink,
}

/// Inode attributes -- metadata for a file or directory.
#[derive(Debug, Clone)]
pub struct InodeAttr {
    pub ino: Ino,
    pub size: u64,
    pub blocks: u64,
    pub atime: SystemTime,
    pub mtime: SystemTime,
    pub ctime: SystemTime,
    pub crtime: SystemTime,
    pub kind: FileType,
    pub perm: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
}

/// A directory entry mapping names to inodes.
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub ino: Ino,
    pub file_type: FileType,
}

/// An inode in the virtual filesystem.
#[derive(Debug, Clone)]
pub struct VfsInode {
    pub attr: InodeAttr,
    /// For directories: child entries.
    pub children: Option<Vec<DirEntry>>,
    /// For regular files: content bytes.
    pub content: Option<Vec<u8>>,
    /// For symlinks: target path.
    pub symlink_target: Option<String>,
    /// Full path in the VFS.
    pub path: String,
    /// Parent inode number.
    pub parent: Ino,
}

/// The virtual filesystem state.
pub struct VirtualFilesystem {
    /// All inodes indexed by inode number.
    inodes: RwLock<HashMap<Ino, VfsInode>>,
    /// Path to inode lookup.
    path_to_ino: RwLock<HashMap<String, Ino>>,
    /// Next available inode number.
    next_ino: AtomicU64,
    /// Policy engine for access control.
    policy: Arc<PolicyEngine>,
    /// Agent ID for this VFS instance.
    agent_id: String,
    /// Backing storage directory (if any).
    backing_dir: Option<std::path::PathBuf>,
}

impl VirtualFilesystem {
    /// Create a new VFS instance for the given agent.
    pub fn new(agent_id: &str, policy: Arc<PolicyEngine>) -> Self {
        let mut inodes = HashMap::new();
        let mut path_to_ino = HashMap::new();

        // Create root directory
        let now = SystemTime::now();
        let root = VfsInode {
            attr: InodeAttr {
                ino: ROOT_INO,
                size: 0,
                blocks: 0,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                kind: FileType::Directory,
                perm: 0o755,
                nlink: 2,
                uid: 0,
                gid: 0,
            },
            children: Some(Vec::new()),
            content: None,
            symlink_target: None,
            path: "/".to_string(),
            parent: ROOT_INO,
        };

        inodes.insert(ROOT_INO, root);
        path_to_ino.insert("/".to_string(), ROOT_INO);

        Self {
            inodes: RwLock::new(inodes),
            path_to_ino: RwLock::new(path_to_ino),
            next_ino: AtomicU64::new(2),
            policy,
            agent_id: agent_id.to_string(),
            backing_dir: None,
        }
    }

    /// Set the backing storage directory for persistent files.
    pub fn set_backing_dir(&mut self, path: std::path::PathBuf) {
        self.backing_dir = Some(path);
    }

    /// Allocate a new inode number.
    fn alloc_ino(&self) -> Ino {
        self.next_ino.fetch_add(1, Ordering::SeqCst)
    }

    /// Look up an inode by number.
    pub fn get_inode(&self, ino: Ino) -> Option<VfsInode> {
        let inodes = self.inodes.read().unwrap();
        inodes.get(&ino).cloned()
    }

    /// Look up an inode by path.
    pub fn lookup_path(&self, path: &str) -> Option<Ino> {
        let path_map = self.path_to_ino.read().unwrap();
        path_map.get(path).copied()
    }

    /// Look up a child entry by parent inode and name.
    pub fn lookup(&self, parent: Ino, name: &str) -> Option<Ino> {
        let inodes = self.inodes.read().unwrap();
        if let Some(parent_inode) = inodes.get(&parent) {
            if let Some(ref children) = parent_inode.children {
                for entry in children {
                    if entry.name == name {
                        return Some(entry.ino);
                    }
                }
            }
        }
        None
    }

    /// Read the contents of a directory.
    pub fn readdir(&self, ino: Ino) -> Result<Vec<DirEntry>, VfsError> {
        let parent_path = {
            let inodes = self.inodes.read().unwrap();
            let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;
            if inode.attr.kind != FileType::Directory {
                return Err(VfsError::NotADirectory);
            }
            inode.path.clone()
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &parent_path, Operation::List);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        let inodes = self.inodes.read().unwrap();
        let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;

        let mut entries = vec![
            DirEntry {
                name: ".".to_string(),
                ino,
                file_type: FileType::Directory,
            },
            DirEntry {
                name: "..".to_string(),
                ino: inode.parent,
                file_type: FileType::Directory,
            },
        ];

        if let Some(ref children) = inode.children {
            entries.extend(children.iter().cloned());
        }

        Ok(entries)
    }

    /// Read file contents.
    pub fn read(&self, ino: Ino, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let file_path = {
            let inodes = self.inodes.read().unwrap();
            let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;
            inode.path.clone()
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &file_path, Operation::Read);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        let inodes = self.inodes.read().unwrap();
        let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;

        if inode.attr.kind != FileType::RegularFile {
            return Err(VfsError::NotAFile);
        }

        let content = inode.content.as_ref().ok_or(VfsError::NotFound)?;
        let start = offset as usize;
        if start >= content.len() {
            return Ok(Vec::new());
        }
        let end = std::cmp::min(start + size as usize, content.len());

        Ok(content[start..end].to_vec())
    }

    /// Write data to a file.
    pub fn write(&self, ino: Ino, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let file_path = {
            let inodes = self.inodes.read().unwrap();
            let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;
            inode.path.clone()
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &file_path, Operation::Write);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        let mut inodes = self.inodes.write().unwrap();
        let inode = inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;

        if inode.attr.kind != FileType::RegularFile {
            return Err(VfsError::NotAFile);
        }

        let content = inode.content.get_or_insert_with(Vec::new);
        let start = offset as usize;

        // Extend if needed
        if start + data.len() > content.len() {
            content.resize(start + data.len(), 0);
        }
        content[start..start + data.len()].copy_from_slice(data);

        inode.attr.size = content.len() as u64;
        inode.attr.mtime = SystemTime::now();

        debug!(
            ino = ino,
            path = %file_path,
            bytes = data.len(),
            "VFS write"
        );

        Ok(data.len() as u32)
    }

    /// Create a new file in a directory.
    pub fn create_file(
        &self,
        parent: Ino,
        name: &str,
        perm: u16,
    ) -> Result<Ino, VfsError> {
        let parent_path = {
            let inodes = self.inodes.read().unwrap();
            let parent_inode = inodes.get(&parent).ok_or(VfsError::NotFound)?;
            parent_inode.path.clone()
        };

        let file_path = if parent_path == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", parent_path, name)
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &file_path, Operation::Create);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        // Check if already exists
        if self.lookup(parent, name).is_some() {
            return Err(VfsError::AlreadyExists);
        }

        let now = SystemTime::now();
        let ino = self.alloc_ino();

        let inode = VfsInode {
            attr: InodeAttr {
                ino,
                size: 0,
                blocks: 0,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                kind: FileType::RegularFile,
                perm,
                nlink: 1,
                uid: 0,
                gid: 0,
            },
            children: None,
            content: Some(Vec::new()),
            symlink_target: None,
            path: file_path.clone(),
            parent,
        };

        let mut inodes = self.inodes.write().unwrap();
        inodes.insert(ino, inode);

        // Add to parent's children
        if let Some(parent_inode) = inodes.get_mut(&parent) {
            if let Some(ref mut children) = parent_inode.children {
                children.push(DirEntry {
                    name: name.to_string(),
                    ino,
                    file_type: FileType::RegularFile,
                });
            }
        }

        let mut path_map = self.path_to_ino.write().unwrap();
        path_map.insert(file_path.clone(), ino);

        debug!(ino = ino, path = %file_path, "Created file");
        Ok(ino)
    }

    /// Create a new directory.
    pub fn mkdir(&self, parent: Ino, name: &str, perm: u16) -> Result<Ino, VfsError> {
        let parent_path = {
            let inodes = self.inodes.read().unwrap();
            let parent_inode = inodes.get(&parent).ok_or(VfsError::NotFound)?;
            parent_inode.path.clone()
        };

        let dir_path = if parent_path == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", parent_path, name)
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &dir_path, Operation::Create);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        if self.lookup(parent, name).is_some() {
            return Err(VfsError::AlreadyExists);
        }

        let now = SystemTime::now();
        let ino = self.alloc_ino();

        let inode = VfsInode {
            attr: InodeAttr {
                ino,
                size: 0,
                blocks: 0,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                kind: FileType::Directory,
                perm,
                nlink: 2,
                uid: 0,
                gid: 0,
            },
            children: Some(Vec::new()),
            content: None,
            symlink_target: None,
            path: dir_path.clone(),
            parent,
        };

        let mut inodes = self.inodes.write().unwrap();
        inodes.insert(ino, inode);

        if let Some(parent_inode) = inodes.get_mut(&parent) {
            if let Some(ref mut children) = parent_inode.children {
                children.push(DirEntry {
                    name: name.to_string(),
                    ino,
                    file_type: FileType::Directory,
                });
            }
            parent_inode.attr.nlink += 1;
        }

        let mut path_map = self.path_to_ino.write().unwrap();
        path_map.insert(dir_path.clone(), ino);

        debug!(ino = ino, path = %dir_path, "Created directory");
        Ok(ino)
    }

    /// Remove a file.
    pub fn unlink(&self, parent: Ino, name: &str) -> Result<(), VfsError> {
        let (ino, file_path) = {
            let ino = self.lookup(parent, name).ok_or(VfsError::NotFound)?;
            let inodes = self.inodes.read().unwrap();
            let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;
            if inode.attr.kind == FileType::Directory {
                return Err(VfsError::IsADirectory);
            }
            (ino, inode.path.clone())
        };

        // Policy check
        let decision = self
            .policy
            .evaluate(&self.agent_id, &file_path, Operation::Delete);
        if !decision.allowed {
            return Err(VfsError::PermissionDenied(decision.reason));
        }

        let mut inodes = self.inodes.write().unwrap();
        inodes.remove(&ino);

        if let Some(parent_inode) = inodes.get_mut(&parent) {
            if let Some(ref mut children) = parent_inode.children {
                children.retain(|e| e.name != name);
            }
        }

        let mut path_map = self.path_to_ino.write().unwrap();
        path_map.remove(&file_path);

        debug!(ino = ino, path = %file_path, "Unlinked file");
        Ok(())
    }

    /// Get attributes for an inode.
    pub fn getattr(&self, ino: Ino) -> Result<InodeAttr, VfsError> {
        let inodes = self.inodes.read().unwrap();
        let inode = inodes.get(&ino).ok_or(VfsError::NotFound)?;
        Ok(inode.attr.clone())
    }

    /// Get the total number of inodes.
    pub fn inode_count(&self) -> usize {
        self.inodes.read().unwrap().len()
    }
}

/// VFS error types.
#[derive(Debug, Clone)]
pub enum VfsError {
    NotFound,
    PermissionDenied(String),
    AlreadyExists,
    NotADirectory,
    NotAFile,
    IsADirectory,
    NoSpace,
    IoError(String),
}

impl std::fmt::Display for VfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VfsError::NotFound => write!(f, "No such file or directory"),
            VfsError::PermissionDenied(reason) => write!(f, "Permission denied: {}", reason),
            VfsError::AlreadyExists => write!(f, "File exists"),
            VfsError::NotADirectory => write!(f, "Not a directory"),
            VfsError::NotAFile => write!(f, "Not a regular file"),
            VfsError::IsADirectory => write!(f, "Is a directory"),
            VfsError::NoSpace => write!(f, "No space left on device"),
            VfsError::IoError(msg) => write!(f, "I/O error: {}", msg),
        }
    }
}

impl VfsError {
    /// Convert to a libc errno value.
    pub fn to_errno(&self) -> i32 {
        match self {
            VfsError::NotFound => libc::ENOENT,
            VfsError::PermissionDenied(_) => libc::EACCES,
            VfsError::AlreadyExists => libc::EEXIST,
            VfsError::NotADirectory => libc::ENOTDIR,
            VfsError::NotAFile => libc::EISDIR,
            VfsError::IsADirectory => libc::EISDIR,
            VfsError::NoSpace => libc::ENOSPC,
            VfsError::IoError(_) => libc::EIO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilitySigner, Operation};
    use chrono::Duration;
    use std::collections::HashSet;

    fn test_vfs() -> VirtualFilesystem {
        let key = CapabilitySigner::generate_key();
        let signer = Arc::new(CapabilitySigner::new(&key));
        let engine = Arc::new(PolicyEngine::new(signer.clone()));

        // Issue a token that allows everything under /workspace
        let mut ops = HashSet::new();
        ops.extend([
            Operation::Read,
            Operation::Write,
            Operation::Create,
            Operation::Delete,
            Operation::List,
            Operation::Stat,
        ]);
        engine
            .issue_token("test-agent", "/workspace/**", ops, Duration::hours(1), 0)
            .unwrap();

        // Also issue a token for root directory listing
        let mut list_ops = HashSet::new();
        list_ops.insert(Operation::List);
        list_ops.insert(Operation::Create);
        engine
            .issue_token("test-agent", "/**", list_ops, Duration::hours(1), 0)
            .unwrap();

        VirtualFilesystem::new("test-agent", engine)
    }

    #[test]
    fn test_root_exists() {
        let vfs = test_vfs();
        let attr = vfs.getattr(ROOT_INO).unwrap();
        assert_eq!(attr.kind, FileType::Directory);
    }

    #[test]
    fn test_create_and_read_file() {
        let vfs = test_vfs();

        // Create workspace directory
        let ws_ino = vfs.mkdir(ROOT_INO, "workspace", 0o755).unwrap();

        // Create file
        let file_ino = vfs.create_file(ws_ino, "test.txt", 0o644).unwrap();

        // Write
        let written = vfs.write(file_ino, 0, b"Hello, FORGE!").unwrap();
        assert_eq!(written, 13);

        // Read
        let data = vfs.read(file_ino, 0, 1024).unwrap();
        assert_eq!(&data, b"Hello, FORGE!");
    }

    #[test]
    fn test_directory_listing() {
        let vfs = test_vfs();
        let ws_ino = vfs.mkdir(ROOT_INO, "workspace", 0o755).unwrap();
        vfs.create_file(ws_ino, "a.txt", 0o644).unwrap();
        vfs.create_file(ws_ino, "b.txt", 0o644).unwrap();

        let entries = vfs.readdir(ws_ino).unwrap();
        // . and .. plus 2 files
        assert_eq!(entries.len(), 4);
    }
}
