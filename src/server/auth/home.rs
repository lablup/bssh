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

//! The home directory of a user, the same for each method to log in.

use std::path::PathBuf;

use crate::shared::auth_types::UserInfo;

/// Give `user` its home: the `configured` one, else that of the system account
/// with the same name, else the usual place of the system, which
/// [`UserInfo::new`] has set.
pub(super) async fn with_home(user: UserInfo, configured: Option<PathBuf>) -> UserInfo {
    let home = match configured {
        Some(home) => Some(home),
        None => of_account(&user.username).await,
    };
    match home {
        Some(home) => user.with_home_dir(home),
        None => user,
    }
}

/// The home of a system account, if there is one with this name.
async fn of_account(name: &str) -> Option<PathBuf> {
    let name = name.to_string();
    // The database may be on another computer.
    let account = tokio::task::spawn_blocking(move || {
        let account = nix::unistd::User::from_name(&name);
        account.unwrap_or_else(|error| {
            tracing::warn!(user = %name, %error, "Cannot look up the system account");
            None
        })
    });
    let home = account.await.ok()??.dir;
    // Such an entry has none. OpenSSH starts in `/` then, but says so.
    (!home.as_os_str().is_empty()).then_some(home)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_home_is_configured_or_that_of_the_account() {
        let home = |name: &str, configured: Option<&str>| {
            let user = with_home(UserInfo::new(name), configured.map(PathBuf::from));
            async { user.await.home_dir }
        };
        let root = nix::unistd::User::from_name("root").unwrap().unwrap().dir;
        assert_ne!(root, UserInfo::new("root").home_dir);
        assert_eq!(home("root", None).await, root);
        assert_eq!(home("root", Some("/srv")).await, PathBuf::from("/srv"));
        let nobody = "bssh-no-such-user";
        assert_eq!(home(nobody, None).await, UserInfo::new(nobody).home_dir);
    }
}
