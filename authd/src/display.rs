//! The compositor of the screen session that is active now.
//!
//! A dialog may only appear there. A caller names a Wayland socket, but the process behind the
//! socket must be the process that controls the session in logind.

use std::collections::HashMap;
use std::fs::{self, File};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tokio::net::UnixStream;
use zbus::connection::socket::ReadHalf;
use zbus::fdo::{ConnectionCredentials, DBusProxy};

const LOGIND_STATE: &str = "/run/systemd";

pub struct Display {
    pub session_id: String,
    /// The connection to the compositor, for the dialog.
    pub socket: OwnedFd,
}

/// The session on the screen, from the state files that only root can write.
#[derive(Debug, PartialEq)]
struct ScreenSession {
    id: String,
    /// The bus name of the compositor.
    controller: String,
}

/// Connects to the display in `env`, if it is the screen of this user.
///
/// Root may ask on the screen of each user: authsudo is setuid, and Config Guard is a service.
pub async fn connect(uid: u32, env: &HashMap<String, String>) -> Result<Display, String> {
    let session = screen_session(Path::new(LOGIND_STATE), uid)?;
    let compositor = bus_credentials(&session.controller).await?;
    let socket = connect_to_process(&socket_path(env)?, &compositor).await?;
    Ok(Display {
        session_id: session.id,
        socket,
    })
}

fn screen_session(state: &Path, uid: u32) -> Result<ScreenSession, String> {
    let id = read_value(&state.join("seats/seat0"), "ACTIVE")?;
    let file = state.join("sessions").join(&id);
    let owner = read_value(&file, "UID")?;
    if uid != 0 && owner != uid.to_string() {
        return Err(format!("the screen shows a session of uid {owner}"));
    }
    let controller = read_value(&file, "CONTROLLER")?;
    Ok(ScreenSession { id, controller })
}

fn read_value(file: &Path, key: &str) -> Result<String, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    text.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(name, value)| *name == key && !value.is_empty())
        .map(|(_, value)| value.to_string())
        .ok_or_else(|| format!("{}: no {key}", file.display()))
}

fn socket_path(env: &HashMap<String, String>) -> Result<PathBuf, String> {
    let value = |key| env.get(key).ok_or_else(|| format!("no {key}"));
    Ok(Path::new(value("XDG_RUNTIME_DIR")?).join(value("WAYLAND_DISPLAY")?))
}

async fn bus_credentials(name: &str) -> Result<ConnectionCredentials, String> {
    let read = async {
        let bus = zbus::Connection::system().await?;
        let name = name.try_into().map_err(zbus::Error::from)?;
        let credentials = DBusProxy::new(&bus)
            .await?
            .get_connection_credentials(name)
            .await?;
        Ok::<_, zbus::Error>(credentials)
    };
    read.await
        .map_err(|error| format!("session controller {name}: {error}"))
}

/// Gives the connection only if this process listens on the socket.
async fn connect_to_process(
    path: &Path,
    process: &ConnectionCredentials,
) -> Result<OwnedFd, String> {
    let connect = async {
        let (mut read, write) = UnixStream::connect(path).await?.into_split();
        let peer = read.peer_credentials().await?;
        let stream = read.reunite(write).map_err(std::io::Error::other)?;
        Ok::<_, std::io::Error>((peer, stream.into_std()?))
    };
    let (peer, stream) = connect
        .await
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if process_identity(&peer)? != process_identity(process)? {
        return Err(format!(
            "{} does not belong to the compositor of the screen",
            path.display()
        ));
    }
    Ok(stream.into())
}

/// The pid and the inode of the pidfd. Linux 6.9 and later never use an inode again, so
/// another process that got the same pid is not equal.
fn process_identity(credentials: &ConnectionCredentials) -> Result<(u32, u64), String> {
    let pid = credentials.process_id().ok_or("no process id")?;
    let pidfd = credentials.process_fd().ok_or("no pidfd")?;
    let inode = pidfd
        .as_fd()
        .try_clone_to_owned()
        .and_then(|pidfd| File::from(pidfd).metadata())
        .map_err(|error| format!("pidfd: {error}"))?
        .ino();
    Ok((pid, inode))
}

#[cfg(test)]
#[path = "display/tests.rs"]
mod tests;
