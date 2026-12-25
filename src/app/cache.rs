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

//! Cache statistics and management functionality

use bssh::ui::Colorize;
use bssh::{diagnosticln as eprintln, ssh::GLOBAL_CACHE, utils::env_vars::describe};

/// Handle cache statistics command
pub async fn handle_cache_stats(detailed: bool, clear: bool, maintain: bool) {
    if clear {
        if let Err(e) = GLOBAL_CACHE.clear() {
            eprintln!("Failed to clear cache: {e}");
            return;
        }
        bssh::outln!("{}", "Cache cleared".green());
    }

    if maintain {
        match GLOBAL_CACHE.maintain().await {
            Ok(removed) => bssh::outln!(
                "{}: Removed {} expired/stale entries",
                "Cache maintenance".yellow(),
                removed
            ),
            Err(e) => {
                eprintln!("Failed to maintain cache: {e}");
                return;
            }
        }
    }

    let stats = match GLOBAL_CACHE.stats() {
        Ok(stats) => stats,
        Err(e) => {
            eprintln!("Failed to get cache stats: {e}");
            return;
        }
    };
    let config = GLOBAL_CACHE.config();

    bssh::outln!("\n{}", "SSH Configuration Cache Statistics".cyan().bold());
    bssh::outln!("=====================================");

    // Basic statistics
    bssh::outln!("\n{}", "Cache Configuration:".bright_blue());
    bssh::outln!(
        "  Enabled: {}",
        if config.enabled {
            format!("{}", "Yes".green())
        } else {
            format!("{}", "No".red())
        }
    );
    bssh::outln!("  Max Entries: {}", config.max_entries.to_string().cyan());
    bssh::outln!("  TTL: {}", format!("{:?}", config.ttl).cyan());

    bssh::outln!("\n{}", "Cache Statistics:".bright_blue());
    bssh::outln!(
        "  Current Entries: {}/{}",
        stats.current_entries.to_string().cyan(),
        stats.max_entries.to_string().yellow()
    );

    let total_requests = stats.hits + stats.misses;
    if total_requests > 0 {
        bssh::outln!(
            "  Hit Rate: {:.1}% ({}/{} requests)",
            (stats.hit_rate() * 100.0).to_string().green(),
            stats.hits.to_string().green(),
            total_requests.to_string().cyan()
        );
        bssh::outln!(
            "  Miss Rate: {:.1}% ({} misses)",
            (stats.miss_rate() * 100.0).to_string().yellow(),
            stats.misses.to_string().yellow()
        );
    } else {
        bssh::outln!("  No cache requests yet");
    }

    bssh::outln!("\n{}", "Eviction Statistics:".bright_blue());
    bssh::outln!(
        "  TTL Evictions: {}",
        stats.ttl_evictions.to_string().yellow()
    );
    bssh::outln!(
        "  Stale Evictions: {}",
        stats.stale_evictions.to_string().yellow()
    );
    bssh::outln!(
        "  LRU Evictions: {}",
        stats.lru_evictions.to_string().yellow()
    );

    if detailed && stats.current_entries > 0 {
        bssh::outln!("\n{}", "Detailed Entry Information:".bright_blue());
        match GLOBAL_CACHE.debug_info() {
            Ok(debug_info) => {
                for (path, info) in debug_info {
                    bssh::outln!("  {}: {}", path.display().to_string().cyan(), info);
                }
            }
            Err(e) => {
                eprintln!("Failed to get debug info: {e}");
            }
        }
    }

    if !config.enabled {
        bssh::outln!("\n{}", "Note: Caching is currently disabled".red());
        bssh::outln!("Unset BSSH_CACHE_ENABLED to enable caching");
    } else if stats.current_entries == 0 && total_requests == 0 {
        // Nothing is stored between runs.
        bssh::outln!(
            "\n{}",
            "Note: Each run of bssh has a cache of its own, so this command always shows an empty one"
                .yellow()
        );
    }

    bssh::outln!("\n{}", "Environment Variables:".bright_blue());
    bssh::outln!(
        "  BSSH_CACHE_ENABLED={}",
        describe("BSSH_CACHE_ENABLED", "yes")
    );
    bssh::outln!("  BSSH_CACHE_SIZE={}", describe("BSSH_CACHE_SIZE", "100"));
    bssh::outln!("  BSSH_CACHE_TTL={}", describe("BSSH_CACHE_TTL", "300"));
}
