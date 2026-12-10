//! Linux inode modes for OCI trees on hosts without Unix filesystem metadata.
//! A guest symlink is a regular backing file containing its verbatim target.

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

pub(crate) const LINK_MODE: u32 = 0o120777;

#[derive(Clone, Debug)]
pub(crate) struct ImageMetadata {
    root: PathBuf,
}

impl ImageMetadata {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn lock(&self) -> io::Result<fs::File> {
        let file = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join("commit.lock"))?;
        file.lock()?;
        Ok(file)
    }

    // Keep metadata outside the export. Separate namespaces let a directory's
    // own mode and its children's records coexist regardless of guest names.
    fn location(&self, rel: &Path) -> io::Result<(PathBuf, PathBuf)> {
        let mut dir = self.root.clone();
        let mut mode = dir.join("mode");
        for component in rel.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            };
            mode = dir.join("m").join(name);
            dir = dir.join("d").join(name);
        }
        Ok((mode, dir))
    }

    pub(crate) fn mode(&self, rel: &Path) -> io::Result<Option<u32>> {
        let (path, _) = self.location(rel)?;
        match fs::File::open(path) {
            Ok(mut file) => {
                let mut bytes = [0; 4];
                file.read_exact(&mut bytes)?;
                Ok(Some(u32::from_le_bytes(bytes)))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn set_mode(&self, rel: &Path, mode: u32) -> io::Result<()> {
        let path = self.record_path(rel)?;
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, mode.to_le_bytes())
    }

    pub(crate) fn record_path(&self, rel: &Path) -> io::Result<PathBuf> {
        self.location(rel).map(|paths| paths.0)
    }

    pub(crate) fn children_path(&self, rel: &Path) -> io::Result<PathBuf> {
        self.location(rel).map(|paths| paths.1)
    }
}
