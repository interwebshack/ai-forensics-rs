use ai_forensics_core::InspectionError;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

pub struct ModelHandle {
    pub reader: Box<dyn Read + Seek>,
    pub len: u64,
}

pub trait ModelSource {
    fn display_name(&self) -> &str;
    fn open(&self) -> Result<ModelHandle, InspectionError>;
}

#[derive(Debug, Clone)]
pub struct LocalFileSource {
    path: PathBuf,
}

impl LocalFileSource {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl ModelSource for LocalFileSource {
    fn display_name(&self) -> &str {
        self.path.to_string_lossy().as_ref()
    }

    fn open(&self) -> Result<ModelHandle, InspectionError> {
        let file = File::open(&self.path)?;
        let len = file.metadata()?.len();
        Ok(ModelHandle {
            reader: Box::new(file),
            len,
        })
    }
}
