//! polkit authority for this machine: decides from the installed policy files and asks authd to
//! confirm. See `docs/specs/polkit-authority.md`.

mod actions;
mod authority;
mod bus;
mod grants;
mod process;
mod rules;
mod session;
mod watch;

use actions::{ACTION_DIRS, ActionPool};
use authority::Authority;
use std::path::Path;
use std::sync::Arc;
use watch::Watch;
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::fdo::RequestNameFlags;
use zbus::{Connection, MessageStream};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();

    let connection = Connection::system().await?;
    let logind_state = Path::new(session::LOGIND_STATE);
    let watch = Watch::new(&ACTION_DIRS.map(Path::new), &logind_state.join("sessions"))?;
    let authority = Arc::new(Authority::new(ActionPool::installed(), logind_state.into()));
    let service = bus::Service::new(connection.clone(), Arc::clone(&authority)).await?;
    connection.object_server().at(bus::PATH, service).await?;
    connection
        .request_name_with_flags(bus::NAME, RequestNameFlags::DoNotQueue.into())
        .await?;

    let mut messages = MessageStream::from(&connection);
    let bus_closed = async { while messages.next().await.is_some() {} };
    tokio::select! {
        () = bus_closed => anyhow::bail!("the system bus closed the connection"),
        result = watch.announce(&connection, &authority) => Ok(result?),
    }
}
