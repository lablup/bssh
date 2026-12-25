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

//! Interactive configuration management.

use super::types::{Config, InteractiveConfig};

impl Config {
    /// The interactive settings for a cluster. Each one that it does not have is
    /// that of the whole file.
    pub fn get_interactive_config(&self, cluster_name: Option<&str>) -> InteractiveConfig {
        let of_file = self.interactive.clone();
        let of_cluster = cluster_name
            .and_then(|name| self.get_cluster(name))
            .and_then(|cluster| cluster.interactive.clone());
        let Some(of_cluster) = of_cluster else {
            return of_file;
        };
        let mut colors = of_file.colors;
        colors.extend(of_cluster.colors);
        InteractiveConfig {
            default_mode: of_cluster.default_mode.or(of_file.default_mode),
            prompt_format: of_cluster.prompt_format.or(of_file.prompt_format),
            history_file: of_cluster.history_file.or(of_file.history_file),
            colors,
            broadcast_prefix: of_cluster.broadcast_prefix.or(of_file.broadcast_prefix),
            node_switch_prefix: of_cluster.node_switch_prefix.or(of_file.node_switch_prefix),
            show_timestamps: of_cluster.show_timestamps.or(of_file.show_timestamps),
            work_dir: of_cluster.work_dir.or(of_file.work_dir),
        }
    }
}
