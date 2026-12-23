//! polkit authority for this machine: decides from the installed policy files and asks authd to
//! confirm. See `docs/specs/polkit-authority.md`.

mod actions;
mod authority;
mod bus;
mod grants;
mod process;
mod rules;
mod session;

use actions::ActionPool;
use authority::Authority;
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::fdo::RequestNameFlags;
use zbus::{Connection, MessageStream};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();

    let connection = Connection::system().await?;
    let authority = Authority::new(ActionPool::installed(), session::LOGIND_STATE.into());
    let service = bus::Service::new(connection.clone(), authority).await?;
    connection.object_server().at(bus::PATH, service).await?;
    connection
        .request_name_with_flags(bus::NAME, RequestNameFlags::DoNotQueue.into())
        .await?;

    let mut messages = MessageStream::from(&connection);
    while messages.next().await.is_some() {}
    anyhow::bail!("the system bus closed the connection")
}
