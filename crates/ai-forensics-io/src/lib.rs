use ai_forensics_core::InspectionError;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

pub trait ReadSeek: Read + Seek {}

impl<T> ReadSeek for T where T: Read + Seek {}

pub struct ModelHandle {
    pub reader: Box<dyn ReadSeek>,
    pub len: u64,
}

pub trait ModelSource {
    fn display_name(&self) -> String;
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
    fn display_name(&self) -> String {
        self.path.to_string_lossy().into_owned()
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
