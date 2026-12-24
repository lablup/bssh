// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The client files of common systems, from `tests/fixtures/ssh_config`.

use std::fs;
use std::path::{Path, PathBuf};

use super::terminal::Workspace;

/// Copy the files of `system` into the workspace, where their `Include` lines then
/// look for each other. Returns the main file.
pub fn install_system(work: &Workspace, system: &str) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ssh_config")
        .join(system);
    let root = work.root.join(system);
    let mut directories = vec![source.clone()];
    while let Some(directory) = directories.pop() {
        let target = root.join(directory.strip_prefix(&source).unwrap());
        fs::create_dir_all(&target).unwrap();
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
                continue;
            }
            let include = format!("Include {}/", root.display());
            let content = fs::read_to_string(&path)
                .unwrap()
                .replace("Include /", &include);
            let file = target.join(path.file_name().unwrap());
            work.write_private(file.to_str().unwrap(), &content);
        }
    }
    ["etc/ssh/ssh_config", "usr/etc/ssh/ssh_config"]
        .map(|name| root.join(name))
        .into_iter()
        .find(|path| path.exists())
        .unwrap()
}
